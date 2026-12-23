"use client"

import { X } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useState } from "react"
import { Button, buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { Disclosure } from "@/components/ui/disclosure"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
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
import providerStyles from "./instance.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]
const providersTrail = [...trail, { label: "Sign-in providers", href: "/settings/instance/providers" as Route }]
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
            <Link href={"/settings/instance/providers/new" as Route} className={buttonClass({ variant: "primary" })}>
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
              rowHref={(row) => (row.settings_unreadable ? undefined : (`/settings/instance/providers/${row.id}` as Route))}
            />
          )}
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}

function ProvidersEmpty() {
  const router = useRouter()
  return (
    <EmptyState id="providers-empty" title="No sign-in providers" action={{ label: "Add provider", onAction: () => router.push("/settings/instance/providers/new" as Route) }}>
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
  const router = useRouter()
  return (
    <>
      <Notice tone="danger" title={UNREADABLE}>
        Kubeify can’t read this provider’s saved settings, so it can’t be used or edited. Delete it and add it again.
      </Notice>
      <Section id="delete-provider" title="Delete provider" description="People who signed in with it keep their accounts but must sign in another way." layout="aside">
        <div>
          <DeleteProvider view={view} onDeleted={() => router.replace("/settings/instance/providers" as Route)} />
        </div>
      </Section>
    </>
  )
}

function ProviderForm({ view }: { view: ProviderView | null }) {
  const router = useRouter()
  const creating = view === null
  const [draft, setDraft] = useState<Draft>(() => draftFrom(view))
  const [replaceSecret, setReplaceSecret] = useState(creating)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft((current) => ({ ...current, [key]: value }))
  const oidc = OIDC_KINDS.includes(draft.kind)
  const nextId = Math.max(-1, ...draft.group_roles.map((item) => item.id)) + 1
  // Customized scopes or fields stay open, as does any of them that has an error.
  const advancedSet = Boolean(draft.scopes.trim() || Object.values(draft.claims).some((value) => value.trim()) || draft.assume_email_verified)
  const advancedInvalid = Boolean(errors.scopes || Object.keys(errors).some((key) => key.startsWith("claims")))

  const save = async () => {
    setSaving(true)
    setErrors({})
    setError(null)
    try {
      if (creating) {
        const created = await api.post<ProviderView>("/instance/auth/providers", {
          kind: draft.kind,
          name: draft.name.trim() || null,
          slug: draft.slug.trim() || null,
          enabled: draft.enabled,
          client_id: draft.client_id.trim(),
          client_secret: draft.client_secret,
          settings: settingsFrom(draft),
        })
        await invalidate("/instance/auth/providers", "/auth/providers")
        notify.success(`Added ${created.name}`, { description: "Register the redirect URI at the provider." })
        router.replace(`/settings/instance/providers/${created.id}` as Route)
      } else {
        const updated = await api.patch<ProviderView>(`/instance/auth/providers/${view.id}`, {
          name: draft.name.trim(),
          slug: draft.slug.trim(),
          enabled: draft.enabled,
          client_id: draft.client_id.trim(),
          ...(replaceSecret && draft.client_secret ? { client_secret: draft.client_secret } : {}),
          settings: settingsFrom(draft),
        })
        setCached(`/instance/auth/providers/${view.id}`, updated)
        await invalidate("/instance/auth/providers", "/auth/providers")
        setReplaceSecret(false)
        set("client_secret", "")
        notify.success("Provider saved")
      }
    } catch (caught) {
      const byField: Record<string, string> = {}
      if (caught instanceof ApiError) {
        for (const item of caught.fieldErrors) byField[item.field.replace(/^settings\//, "")] = item.message
      }
      setErrors({ ...fieldErrors(caught), ...byField })
      setError(errorMessage(caught))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        void save()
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
            <FormField label="Type">
              <SelectInput options={kinds} value={draft.kind} onValueChange={(value) => set("kind", (value ?? "github") as ProviderKind)} name="provider-kind" />
            </FormField>
          ) : null}
          <FormField label="Name" description="Shown on the sign-in button: “Continue with …”." error={errors.name}>
            <TextInput name="provider-name" placeholder={providerKindLabels[draft.kind]} value={draft.name} onValueChange={(value: string) => set("name", value)} />
          </FormField>
          <FormField label="Short name" description="Part of the redirect URI." error={errors.slug}>
            <TextInput name="provider-slug" mono spellCheck={false} autoCapitalize="off" placeholder={slugify(draft.name || draft.kind)} value={draft.slug} onValueChange={(value: string) => set("slug", value)} />
          </FormField>
          <SwitchField label="Enabled" description="Show it on the sign-in page." checked={draft.enabled} onCheckedChange={(checked: boolean) => set("enabled", checked)} />
        </div>
      </Section>
      <Section id="credentials" title="Credentials" description="From the OAuth app you registered at the provider." layout="aside">
        <div className={styles.form}>
          <FormField label="Client ID" error={errors.client_id}>
            <TextInput name="client-id" mono spellCheck={false} autoCapitalize="off" required value={draft.client_id} onValueChange={(value: string) => set("client_id", value)} />
          </FormField>
          {replaceSecret ? (
            <FormField label="Client secret" description={creating ? "Stored encrypted. It’s never shown again." : "Replaces the stored secret when you save."} error={errors.client_secret}>
              <TextInput type="password" name="client-secret" autoComplete="new-password" required={creating} value={draft.client_secret} onValueChange={(value: string) => set("client_secret", value)} />
            </FormField>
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
            <FormField label="Issuer or discovery URL" description="Like https://id.example.com or its /.well-known/openid-configuration." error={errors.issuer_url}>
              <TextInput name="issuer-url" type="url" spellCheck={false} required value={draft.issuer_url} onValueChange={(value: string) => set("issuer_url", value)} />
            </FormField>
          ) : null}
          {draft.kind === "gitlab" ? (
            <FormField label="GitLab URL" description="For self-managed GitLab. Leave empty for gitlab.com." error={errors.issuer_url}>
              <TextInput name="issuer-url" type="url" spellCheck={false} value={draft.issuer_url} onValueChange={(value: string) => set("issuer_url", value)} />
            </FormField>
          ) : null}
          {draft.kind === "github" ? (
            <FormField label="GitHub Enterprise URL" description="Leave empty for github.com." error={errors.base_url}>
              <TextInput name="base-url" type="url" spellCheck={false} value={draft.base_url} onValueChange={(value: string) => set("base_url", value)} />
            </FormField>
          ) : null}
          {draft.kind === "microsoft" ? (
            <FormField label="Tenant" description="common, organizations, consumers, or your tenant ID." error={errors.tenant}>
              <TextInput name="tenant" mono spellCheck={false} required value={draft.tenant} onValueChange={(value: string) => set("tenant", value)} />
            </FormField>
          ) : null}
        {oidc ? (
          <Disclosure title="Advanced" summary={advancedSet ? "Customized" : "Standard"} defaultOpen={advancedSet} invalid={advancedInvalid}>
            <div className={styles.form}>
              <FormField label="Permissions to request (scopes)" description="Separate with spaces. Default: openid email profile." error={errors.scopes}>
                <TextInput name="scopes" mono spellCheck={false} autoCapitalize="off" placeholder="openid email profile" value={draft.scopes} onValueChange={(value: string) => set("scopes", value)} />
              </FormField>
              <p className={styles.muted}>Which fields (OpenID Connect calls them claims) of the sign-in token hold the person’s details. Leave empty for the standard ones.</p>
              <div className={styles.split}>
                {(["email", "email_verified", "name", "groups"] as const).map((claim) => (
                  <FormField key={claim} label={claimLabels[claim]} error={errors[`claims/${claim}`]}>
                    <TextInput
                      name={`claim-${claim}`}
                      mono
                      spellCheck={false}
                      autoCapitalize="off"
                      placeholder={claim}
                      value={draft.claims[claim]}
                      onValueChange={(value: string) => set("claims", { ...draft.claims, [claim]: value })}
                    />
                  </FormField>
                ))}
              </div>
              <SwitchField
                label="Trust emails as verified"
                description="Only for providers that check every address but don’t send the email_verified field."
                checked={draft.assume_email_verified}
                onCheckedChange={(checked: boolean) => set("assume_email_verified", checked)}
              />
            </div>
          </Disclosure>
        ) : null}
        </div>
      </Section>
      {oidc ? (
        <Section id="group-roles" title="Roles from groups" description="People in these groups get the role in the default organization when they sign in. Owner can’t be granted this way." layout="aside">
          <div className={styles.form}>
            {draft.group_roles.length > 0 ? (
              <ul className={providerStyles.mappings} aria-label="Group to role rules">
                {draft.group_roles.map((rule, index) => (
                  <li key={rule.id} className={providerStyles.mapping}>
                    <FormField label="Group" error={errors[`group_roles/${index}/group`]}>
                      <TextInput
                        name={`group-${rule.id}`}
                        mono
                        spellCheck={false}
                        value={rule.group}
                        onValueChange={(value: string) => set("group_roles", draft.group_roles.map((item) => (item.id === rule.id ? { ...item, group: value } : item)))}
                      />
                    </FormField>
                    <FormField label="Role" error={errors[`group_roles/${index}/role`]}>
                      <SelectInput
                        options={mappableRoles}
                        value={rule.role}
                        onValueChange={(value) => set("group_roles", draft.group_roles.map((item) => (item.id === rule.id ? { ...item, role: value ?? "viewer" } : item)))}
                        name={`role-${rule.id}`}
                      />
                    </FormField>
                    <Button
                      variant="ghost"
                      iconOnly
                      className={providerStyles.remove}
                      aria-label={`Remove rule for ${rule.group || "group"}`}
                      onClick={() => set("group_roles", draft.group_roles.filter((item) => item.id !== rule.id))}
                    >
                      <X aria-hidden="true" />
                    </Button>
                  </li>
                ))}
              </ul>
            ) : null}
            <div>
              <Button size="sm" onClick={() => set("group_roles", [...draft.group_roles, { id: nextId, group: "", role: "viewer" }])}>
                Add rule
              </Button>
            </div>
          </div>
        </Section>
      ) : null}
      <div className={providerStyles.saveRow}>
        <Button type="submit" variant="primary" pending={saving}>
          {creating ? "Add provider" : "Save"}
        </Button>
        {error ? (
          <p className={styles.error} role="alert">
            {error}
          </p>
        ) : null}
      </div>
      {view ? (
        <Section id="delete-provider" title="Delete provider" description="People who signed in with it keep their accounts but must sign in another way." layout="aside">
          <div>
            <DeleteProvider view={view} onDeleted={() => router.replace("/settings/instance/providers" as Route)} />
          </div>
        </Section>
      ) : null}
    </form>
  )
}
