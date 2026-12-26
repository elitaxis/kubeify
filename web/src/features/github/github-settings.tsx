"use client"

import { ExternalLink } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { Disclosure } from "@/components/ui/disclosure"
import { Tag } from "@/components/ui/tag"
import { EmptyState } from "@/components/ui/empty-state"
import { CheckboxField, FormField, TextInput, CodeEditor, FilePicker } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api, apiFetch, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { GithubApp, GithubDelivery, GithubDeliveryList, GithubInstallation, GithubRemediationPolicy, GithubRepositoryView, ItemList, ManifestFlow } from "@/lib/api/types"
import { apiKey, invalidate, setCached, useApi } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { useLocationParams } from "@/lib/location"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import styles from "./github.module.css"
import { remediationPath, VulnerabilityReports } from "./vulnerability-reports"

export const INSTALL_GUIDE = "https://github.com/elitaxis/kubeify/blob/main/docs/install.md#connecting-github"
const githubHref = "/settings/integrations/github" as Route
const trail = [{ label: "Settings", href: "/settings" as Route }]

export function githubAppHref(id: string): Route {
  return `${githubHref}/${id}` as Route
}

// One line on what webhooks need, from the install guide.
export function PublicUrlHint() {
  return (
    <p className={styles.note}>
      GitHub must be able to reach Kubeify: it needs a public web address with an HTTPS certificate GitHub trusts, on port 443.{" "}
      <a className="link" href={INSTALL_GUIDE} target="_blank" rel="noreferrer">
        Install guide
      </a>
    </p>
  )
}

// What to do when Kubeify has no public web address yet (the manifest flow answers 409): Kubeify admins get the
// place to set the dashboard address, everyone else whom to ask.
export function PublicAddressFix() {
  const { instanceAdmin } = useWorkspace()
  return instanceAdmin ? (
    <>
      Set the dashboard address in <Link className="link" href={"/settings/instance/domains" as Route}>Settings → Kubeify → Addresses</Link>, re-run <span className="mono">kubeify install --public-url https://&lt;dashboard address&gt;</span>,
      then try again.
    </>
  ) : (
    <>Ask a Kubeify admin to set the public web address, then try again.</>
  )
}

// A server message as a sentence (GitHub's own wording may end without a full stop).
function sentence(text: string) {
  return /[.!?]$/.test(text.trim()) ? text.trim() : `${text.trim()}.`
}

// GitHub's webhook URL for the app isn't Kubeify's (the last check failed, or it points somewhere Kubeify didn't set).
function webhookOff(app: GithubApp) {
  const outcome = app.webhook_sync?.outcome
  return outcome === "failed" || outcome === "foreign"
}

function appStatus(app: GithubApp): { tone: Tone; label: string } {
  if (app.state !== "active") return { tone: "pending", label: "Waiting for GitHub" }
  return webhookOff(app) ? { tone: "warning", label: "Check webhook URL" } : { tone: "success", label: "Connected" }
}

function useGithubPermissions() {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  return { org, perms, canManage: perms.can("provider:manage") }
}

export function GithubAppsScreen() {
  const { org, canManage } = useGithubPermissions()
  const apps = useApi<ItemList<GithubApp>>(org ? `/orgs/${org.id}/github/apps` : null)
  const [dialog, setDialog] = useState<"connect" | "import" | null>(null)
  const items = apps.data?.items ?? []
  return (
    <>
      <PageHeader
        title="GitHub"
        trail={trail}
        description="Deploy on push, preview pull requests and report deploy status on commits."
        actions={
          canManage && items.length > 0 ? (
            <Button variant="primary" onClick={() => setDialog("connect")}>
              Connect GitHub
            </Button>
          ) : undefined
        }
      />
      <SettingsBody>
        <div className={styles.stack}>
          {apps.error && !apps.data ? (
            <LoadError error={apps.error} onRetry={() => apps.reload()} what="GitHub apps" />
          ) : !apps.data ? (
            <SkeletonLines lines={4} label="Loading GitHub apps…" />
          ) : items.length === 0 ? (
            <EmptyState
              id="github-empty"
              title="Connect GitHub"
              action={canManage ? { label: "Connect GitHub", onAction: () => setDialog("connect") } : { label: "Connect GitHub", unavailableReason: "Ask an organization admin to connect it." }}
            >
              Kubeify creates a GitHub App for this organization, then you install it on the repositories you want to deploy.
            </EmptyState>
          ) : (
            <DataTable<GithubApp>
              label="GitHub apps"
              rows={items}
              rowKey={(row) => row.id}
              rowHref={(row) => githubAppHref(row.id)}
              columns={[
                { key: "name", header: "App", cell: (row) => <StackedCell primary={row.name} secondary={row.slug ?? undefined} mono hideSecondaryOnNarrow /> },
                {
                  key: "state",
                  header: "Status",
                  cell: (row) => {
                    const status = appStatus(row)
                    return <Status tone={status.tone} label={status.label} />
                  },
                },
                { key: "owner", header: "Owner", cell: (row) => row.owner_login ?? "—", muted: true, hideOnNarrow: true },
                { key: "host", header: "Host", cell: (row) => new URL(row.web_url).host, muted: true, hideOnNarrow: true, mono: true },
                { key: "created", header: "Added", cell: (row) => formatRelative(row.created_at), muted: true, align: "end", hideOnNarrow: true },
              ]}
            />
          )}
          {canManage ? (
            <p className={styles.muted}>
              Already have a GitHub App, or using GitHub Enterprise Server?{" "}
              <button type="button" className={styles.linkButton} onClick={() => setDialog("import")}>
                Use an existing app
              </button>
            </p>
          ) : null}
          <PublicUrlHint />
        </div>
      </SettingsBody>
      {org && canManage ? (
        <>
          <ConnectDialog key={org.id} orgId={org.id} open={dialog === "connect"} onOpenChange={(open) => setDialog(open ? "connect" : null)} />
          <ImportDialog orgId={org.id} open={dialog === "import"} onOpenChange={(open) => setDialog(open ? "import" : null)} />
        </>
      ) : null}
    </>
  )
}

// GitHub requires a top-level form POST of the manifest; a fetch can't start the flow.
function postManifest(flow: ManifestFlow) {
  const form = document.createElement("form")
  form.method = "post"
  form.action = flow.post_url
  form.hidden = true
  const field = document.createElement("input")
  field.type = "hidden"
  field.name = "manifest"
  field.value = JSON.stringify(flow.manifest)
  form.append(field)
  document.body.append(form)
  form.submit()
}

function ConnectDialog({ orgId, open, onOpenChange }: { orgId: string; open: boolean; onOpenChange: (open: boolean) => void }) {
  const [organization, setOrganization] = useState("")
  const [runners, setRunners] = useState(false)
  const [name, setName] = useState("")
  const [webUrl, setWebUrl] = useState("")
  const [needsPublicUrl, setNeedsPublicUrl] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setRunners(false)
        onOpenChange(next)
      }}
      title="Connect GitHub"
      description="You’ll confirm the new app on GitHub, then come back here to install it."
      submitLabel="Continue on GitHub"
      onSubmit={async () => {
        setErrors({})
        setNeedsPublicUrl(false)
        try {
          const flow = await api.post<ManifestFlow>(`/orgs/${orgId}/github/apps/manifest`, {
            organization: organization.trim() || null,
            name: name.trim() || null,
            web_url: webUrl.trim() || null,
            ...(runners ? { runners: true } : {}),
          })
          postManifest(flow)
          return false
        } catch (caught) {
          if (caught instanceof ApiError && caught.status === 409) {
            setNeedsPublicUrl(true)
            return false
          }
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return { refused: caught }
        }
      }}
    >
      {needsPublicUrl ? (
        <Notice
          tone="warning"
          title="Kubeify has no public web address yet."
          action={
            <a className="link" href={INSTALL_GUIDE} target="_blank" rel="noreferrer">
              Install guide
            </a>
          }
        >
          GitHub has to reach Kubeify over HTTPS. <PublicAddressFix />
        </Notice>
      ) : null}
      <FormField label="GitHub organization" description="Leave empty to create the app under your own GitHub account." error={errors.organization}>
        <TextInput mono value={organization} onValueChange={(value: string) => setOrganization(value)} placeholder="acme" spellCheck={false} autoCapitalize="off" />
      </FormField>
      <FormField label="App name" description="Must be unique on GitHub. Default: Kubeify (your organization)." error={errors.name}>
        <TextInput value={name} onValueChange={(value: string) => setName(value)} />
      </FormField>
      <CheckboxField
        label="Request self-hosted runner permissions"
        description="Lets the app manage repository administration (write), read Actions and receive workflow job events. Turn runners on separately in each server’s settings."
        checked={runners}
        onCheckedChange={setRunners}
      />
      <Disclosure title="GitHub Enterprise Server" defaultOpen={Boolean(errors.web_url)}>
        <FormField label="Server URL" error={errors.web_url}>
          <TextInput mono value={webUrl} onValueChange={(value: string) => setWebUrl(value)} placeholder="https://github.example.com" spellCheck={false} />
        </FormField>
      </Disclosure>
      <PublicUrlHint />
    </TaskDialog>
  )
}

function PemField({ label, value, onChange, error, description }: { label: string; value: string; onChange: (value: string) => void; error?: string; description?: ReactNode }) {
  return (
    <>
      <FormField label={label} description={description} error={error}>
        <CodeEditor rows={5} value={value} onChange={(event) => onChange(event.target.value)} spellCheck={false} placeholder="-----BEGIN RSA PRIVATE KEY-----" name="private-key" />
      </FormField>
      <div>
        <FilePicker label="Or choose the .pem file" accept=".pem,application/x-pem-file,text/plain" onText={onChange} />
      </div>
    </>
  )
}

function ImportDialog({ orgId, open, onOpenChange }: { orgId: string; open: boolean; onOpenChange: (open: boolean) => void }) {
  const router = useRouter()
  const [appId, setAppId] = useState("")
  const [pem, setPem] = useState("")
  const [secret, setSecret] = useState("")
  const [webUrl, setWebUrl] = useState("")
  const [created, setCreated] = useState<GithubApp | null>(null)
  const [errors, setErrors] = useState<Record<string, string>>({})
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next && created) router.push(githubAppHref(created.id))
        if (!next) setCreated(null)
        onOpenChange(next)
      }}
      title={created ? `${created.name} is connected` : "Use an existing GitHub App"}
      description={created ? "Paste this webhook URL into the app’s settings on GitHub." : "Kubeify checks the credentials with GitHub before saving them, encrypted."}
      submitLabel="Add app"
      footer={created ? <DialogDone label="Open the app" /> : undefined}
      onSubmit={async () => {
        setErrors({})
        try {
          const app = await api.post<GithubApp>(`/orgs/${orgId}/github/apps`, {
            app_id: Number(appId),
            private_key: pem,
            webhook_secret: secret,
            web_url: webUrl.trim() || null,
          })
          await invalidate(`/orgs/${orgId}/github`)
          setCreated(app)
          return false
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return { refused: caught }
        }
      }}
    >
      {created ? (
        created.webhook_url ? (
          <Copyable value={created.webhook_url} label="Webhook URL" variant="block" />
        ) : (
          <Notice tone="warning" title="No webhook URL yet">Set Kubeify’s public web address first. GitHub can’t deliver pushes without it.</Notice>
        )
      ) : (
        <>
          <FormField label="App ID" description="On the app’s settings page on GitHub, under About." error={errors.app_id}>
            <TextInput inputMode="numeric" value={appId} onValueChange={(value: string) => setAppId(value.replace(/\D/g, ""))} required mono />
          </FormField>
          <PemField label="Private key" value={pem} onChange={setPem} error={errors.private_key} />
          <FormField label="Webhook secret" error={errors.webhook_secret}>
            <TextInput type="password" value={secret} onValueChange={(value: string) => setSecret(value)} required autoComplete="new-password" />
          </FormField>
          <FormField label="GitHub Enterprise Server URL" description="Leave empty for github.com." error={errors.web_url}>
            <TextInput mono value={webUrl} onValueChange={(value: string) => setWebUrl(value)} placeholder="https://github.example.com" spellCheck={false} />
          </FormField>
        </>
      )}
    </TaskDialog>
  )
}

// GitHub sends the browser back here with ?code&state after the app was created.
export function GithubCallbackScreen() {
  const { query, ready } = useLocationParams()
  const [result, setResult] = useState<{ app?: GithubApp; error?: unknown } | null>(null)
  const started = useRef(false)
  const code = query.get("code")
  const state = query.get("state")
  useEffect(() => {
    if (!ready || started.current) return
    started.current = true
    if (!code || !state) {
      queueMicrotask(() => setResult({ error: new Error("missing") }))
      return
    }
    api
      .post<GithubApp>("/github/apps/manifest/complete", { code, state })
      .then((app) => {
        setResult({ app })
        void invalidate((key) => key.includes("/github/"))
      })
      .catch((error: unknown) => setResult({ error }))
  }, [ready, code, state])

  const expired = result?.error instanceof ApiError ? result.error.status === 404 : Boolean(result?.error && !(result.error instanceof ApiError))
  return (
    <>
      <PageHeader title="Connect GitHub" trail={[...trail, { label: "GitHub", href: githubHref }]} />
      <SettingsBody>
        <div className={styles.stack}>
          {!result ? (
            <SkeletonLines lines={3} label="Finishing the connection with GitHub…" />
          ) : result.app ? (
            <>
              <Notice tone="success" title={`${result.app.name} is connected`} live>
                Install it on the GitHub accounts and repositories you want to deploy.
              </Notice>
              <div className={styles.actions}>
                {result.app.install_url ? (
                  <a href={result.app.install_url} className={buttonClass({ variant: "primary" })} target="_blank" rel="noreferrer">
                    Install on GitHub
                    <ExternalLink aria-hidden="true" />
                  </a>
                ) : null}
                <Link href={githubAppHref(result.app.id)} className="link">
                  Open the app in Kubeify
                </Link>
              </div>
            </>
          ) : expired ? (
            <Notice tone="warning" title="This link has expired. Start again." action={<Link href={githubHref} className="link">Back to GitHub settings</Link>}>
              A GitHub connection link works once, for one hour.
            </Notice>
          ) : (
            <LoadError error={result.error} onRetry={() => window.location.reload()} what="the GitHub connection" />
          )}
        </div>
      </SettingsBody>
    </>
  )
}

export function GithubAppScreen({ appId }: { appId: string }) {
  const { org, canManage, perms } = useGithubPermissions()
  const router = useRouter()
  const key = `/github/apps/${appId}`
  const app = useApi<GithubApp>(key)
  const data = app.data
  const appTrail = [...trail, { label: "GitHub", href: githubHref }]
  if (!data) {
    const missing = app.error instanceof ApiError && app.error.status === 404
    return (
      <>
        <PageHeader title={missing ? "App not found" : "GitHub app"} trail={appTrail} />
        <SettingsBody>
          {missing ? <Notice title="This app doesn’t exist, or it belongs to another organization." /> : app.error ? <LoadError error={app.error} onRetry={() => app.reload()} what="the app" /> : <SkeletonLines lines={6} label="Loading the app…" />}
        </SettingsBody>
      </>
    )
  }
  const status = appStatus(data)
  return (
    <>
      <PageHeader
        title={data.name}
        trail={appTrail}
        status={<Status tone={status.tone} label={status.label} />}
        meta={
          <>
            {data.slug ? <span className="mono">{data.slug}</span> : null}
            {data.owner_login ? <span>Owned by {data.owner_login}</span> : null}
            {data.html_url ? (
              <span>
                <a className="link" href={data.html_url} target="_blank" rel="noreferrer">
                  Settings on GitHub
                </a>
              </span>
            ) : null}
          </>
        }
        actions={
          data.install_url && data.state === "active" ? (
            <a href={data.install_url} className={buttonClass({ variant: "primary" })} target="_blank" rel="noreferrer">
              Install on GitHub
              <ExternalLink aria-hidden="true" />
            </a>
          ) : undefined
        }
      />
      <SettingsBody>
        <div>
          {data.state === "pending" ? (
            <Notice tone="pending" title="GitHub hasn’t confirmed this app yet.">
              The registration started but didn’t come back. Remove it and connect GitHub again.
            </Notice>
          ) : null}
          {org ? <Installations app={data} orgId={org.id} canManage={canManage} /> : null}
          <Webhook app={data} canManage={canManage} permsLoading={perms.loading} />
          {canManage ? <Credentials app={data} /> : null}
          {canManage ? (
            <Section id="remove" title="Remove" layout="aside" description="Apps built from this GitHub app’s repositories stop deploying until they use another source.">
              <div>
                <DestructiveConfirm
                  resourceName={data.slug ?? data.name}
                  resourceKind="app"
                  actionLabel="Remove app"
                  consequences={[
                    "Kubeify forgets the app’s credentials, installations and webhook deliveries.",
                    "Pushes no longer deploy, and apps using its repositories can’t build.",
                    "The app itself stays on GitHub: delete it there too if you no longer need it.",
                  ]}
                  onConfirm={async () => {
                    await api.delete(`/github/apps/${data.id}`, { confirm: data.slug ?? data.name })
                    announce(`Removed ${data.name}`)
                    await invalidate(`/orgs/${data.org_id}/github`)
                    router.push(githubHref)
                  }}
                />
              </div>
            </Section>
          ) : null}
        </div>
      </SettingsBody>
    </>
  )
}

function Installations({ app, orgId, canManage }: { app: GithubApp; orgId: string; canManage: boolean }) {
  const key = `/orgs/${orgId}/github/installations`
  const list = useApi<ItemList<GithubInstallation>>(key)
  const [syncing, setSyncing] = useState(false)
  const [open, setOpen] = useState<GithubInstallation | null>(null)
  const rows = (list.data?.items ?? []).filter((item) => item.app_id === app.id)
  return (
    <Section
      id="installations"
      title="Installations"
      actions={
        canManage && app.state === "active" ? (
          <Button
            size="sm"
            pending={syncing}
            onClick={async () => {
              setSyncing(true)
              try {
                await api.post(`/github/apps/${app.id}/installations/sync`)
                notify.success("Synced from GitHub")
                await invalidate(key)
              } catch (caught) {
                notify.error("Couldn’t sync from GitHub", { description: errorMessage(caught) })
              } finally {
                setSyncing(false)
              }
            }}
          >
            Sync from GitHub
          </Button>
        ) : undefined
      }
    >
      {canManage && rows.length > 0 ? (
        <p className={styles.hint}>Open an account to choose which repositories get pull requests and issues for image vulnerabilities.</p>
      ) : null}
      {list.error ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="installations" />
      ) : (
        <DataTable<GithubInstallation>
          label="Installations"
          rows={rows}
          rowKey={(row) => row.id}
          loading={!list.data}
          onRowSelect={(row) => setOpen(row)}
          empty={app.state === "active" ? "Not installed anywhere yet. Install it on GitHub, then sync." : "Installations appear once GitHub confirms the app."}
          columns={[
            {
              key: "account",
              header: "Account",
              cell: (row) => (
                <span className={styles.inline}>
                  <span translate="no">{row.account_login}</span>
                  {row.suspended ? <Tag>Suspended</Tag> : null}
                </span>
              ),
            },
            { key: "type", header: "Type", cell: (row) => (row.account_type === "Organization" ? "Organization" : "User"), muted: true, hideOnNarrow: true },
            {
              key: "repos",
              header: "Repositories",
              cell: (row) => (row.repository_selection === "all" ? `All repositories (${row.repository_count})` : plural(row.repository_count, "chosen repository", "chosen repositories")),
              muted: true,
              sortValue: (row) => row.repository_count,
            },
            { key: "synced", header: "Last sync", cell: (row) => (row.repositories_synced_at ? formatRelative(row.repositories_synced_at) : "Never"), muted: true, align: "end", hideOnNarrow: true },
          ]}
        />
      )}
      {open ? <RepositoriesPanel installation={open} canManage={canManage} onClose={() => setOpen(null)} /> : null}
    </Section>
  )
}

function RepositoriesPanel({ installation, canManage, onClose }: { installation: GithubInstallation; canManage: boolean; onClose: () => void }) {
  const key = `/github/installations/${installation.id}/repositories`
  const repos = useApi<ItemList<GithubRepositoryView>>(key)
  const policy = useApi<GithubRemediationPolicy>(canManage ? remediationPath(installation.id) : null)
  const [syncing, setSyncing] = useState(false)
  return (
    <SidePanel open onOpenChange={(next) => (next ? undefined : onClose())} title={`Repositories of ${installation.account_login}`} description={installation.repository_selection === "all" ? "All repositories of the account." : "Repositories chosen on GitHub."}>
      <div className={styles.stack}>
        {canManage ? (
          <div>
            <Button
              size="sm"
              pending={syncing}
              onClick={async () => {
                setSyncing(true)
                try {
                  await api.post(`${key}/sync`)
                  await invalidate(key)
                  notify.success("Repositories synced")
                } catch (caught) {
                  notify.error("Couldn’t sync repositories", { description: errorMessage(caught) })
                } finally {
                  setSyncing(false)
                }
              }}
            >
              Sync repositories
            </Button>
          </div>
        ) : null}
        {policy.error && !policy.data ? <LoadError error={policy.error} onRetry={() => policy.reload()} what="the vulnerability report settings" /> : null}
        {policy.data ? (
          <VulnerabilityReports installation={installation} policy={policy.data} repos={repos} />
        ) : canManage && !policy.error ? (
          <SkeletonLines lines={6} label="Loading repositories…" />
        ) : repos.error ? (
          <LoadError error={repos.error} onRetry={() => repos.reload()} what="repositories" />
        ) : (
          <DataTable<GithubRepositoryView>
            label={`Repositories of ${installation.account_login}`}
            dense
            rows={repos.data?.items ?? []}
            rowKey={(row) => String(row.repository_id)}
            loading={!repos.data}
            empty="No repositories cached yet. Sync to list them."
            columns={[
              { key: "name", header: "Repository", cell: (row) => <StackedCell primary={row.full_name} secondary={row.default_branch} mono /> },
              { key: "flags", header: "", cell: (row) => [row.private ? "Private" : "Public", row.archived ? "Archived" : null].filter(Boolean).join(" · "), muted: true, align: "end" },
            ]}
          />
        )}
      </div>
    </SidePanel>
  )
}

const deliveryTones: Record<string, Tone> = { processed: "success", ignored: "idle", failed: "danger", queued: "pending" }
// What GitHub calls an event, in words: "workflow_job.in_progress" is an Actions job starting. The raw name stays in
// the delivery's details.
const eventNames: Record<string, string> = {
  push: "Push",
  ping: "Connection test",
  pull_request: "Pull request",
  installation: "App installation",
  installation_repositories: "Repositories changed",
  workflow_job: "Actions job",
  workflow_run: "Actions run",
  check_run: "Check run",
  check_suite: "Check suite",
}
const eventActions: Record<string, string> = {
  "installation.created": "App installed",
  "installation.deleted": "App uninstalled",
  "installation.suspend": "App suspended",
  "installation.unsuspend": "App resumed",
  "installation.new_permissions_accepted": "App permissions accepted",
  "installation_repositories.added": "Repositories added",
  "installation_repositories.removed": "Repositories removed",
  "pull_request.opened": "Pull request opened",
  "pull_request.synchronize": "Pull request updated",
  "pull_request.reopened": "Pull request reopened",
  "pull_request.closed": "Pull request closed",
  "workflow_job.queued": "Actions job queued",
  "workflow_job.in_progress": "Actions job started",
  "workflow_job.completed": "Actions job finished",
}

function words(identifier: string): string {
  const text = identifier.replace(/[._]+/g, " ").trim()
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export function eventLabel(event: string, action?: string | null): string {
  if (action) return eventActions[`${event}.${action}`] ?? `${eventNames[event] ?? words(event)} ${words(action).toLowerCase()}`
  return eventNames[event] ?? words(event)
}

const deliveryLabels: Record<string, string> = { processed: "Processed", ignored: "Ignored", failed: "Failed", queued: "Waiting" }

function deliveryLabel(state: string): string {
  return deliveryLabels[state] ?? `${state.charAt(0).toUpperCase()}${state.slice(1).replace(/_/g, " ")}`
}

function Webhook({ app, canManage, permsLoading }: { app: GithubApp; canManage: boolean; permsLoading: boolean }) {
  const [updating, setUpdating] = useState(false)
  const sync = app.webhook_sync
  async function update() {
    setUpdating(true)
    try {
      const next = await api.post<GithubApp>(`/github/apps/${app.id}/webhook/sync`)
      setCached(`/github/apps/${app.id}`, next)
      await invalidate(`/orgs/${app.org_id}/github/apps`)
      if (next.webhook_sync?.outcome === "failed") notify.error("Couldn’t update the webhook URL", { description: next.webhook_sync.message ?? undefined })
      else notify.success("GitHub delivers to Kubeify’s webhook URL")
    } catch (caught) {
      notify.error("Couldn’t update the webhook URL", { description: errorMessage(caught) })
    } finally {
      setUpdating(false)
    }
  }
  return (
    <Section id="webhook" title="Webhook" description={app.webhook_url ? undefined : "Needs a public web address."}>
      <div className={styles.stack}>
        {sync && webhookOff(app) ? (
          <Notice
            tone="warning"
            title={sync.outcome === "failed" ? "GitHub may still deliver to an old webhook URL" : "GitHub delivers this app’s webhooks elsewhere"}
            action={
              canManage ? (
                <Button size="sm" pending={updating} onClick={() => void update()}>
                  Update webhook URL
                </Button>
              ) : undefined
            }
          >
            {sentence(sync.message ?? "Pushes may not reach Kubeify.")} {canManage ? null : "Ask an organization admin to update it. "}
            Last checked: {formatRelative(sync.checked_at)}.
          </Notice>
        ) : null}
        {app.webhook_url ? <Copyable value={app.webhook_url} label="Webhook URL" variant="block" /> : <Notice tone="warning" title="No webhook URL">Set Kubeify’s public web address so GitHub can deliver events.</Notice>}
        <PublicUrlHint />
      </div>
      {canManage ? <div className={styles.deliveries}><Deliveries app={app} /></div> : permsLoading ? null : <p className={styles.muted}>Only organization admins can see recent deliveries.</p>}
    </Section>
  )
}

function Deliveries({ app }: { app: GithubApp }) {
  const key = apiKey(`/github/apps/${app.id}/deliveries`, { limit: 25 })
  const first = useApi<GithubDeliveryList>(key)
  const [older, setOlder] = useState<GithubDelivery[]>([])
  const [cursor, setCursor] = useState<string | null | undefined>(undefined)
  const [open, setOpen] = useState<GithubDelivery | null>(null)
  const next = cursor === undefined ? first.data?.next_before : cursor
  const rows = [...(first.data?.items ?? []), ...older]
  return (
    <>
      <h3 className={styles.subhead}>Recent deliveries</h3>
      {first.error ? (
        <LoadError error={first.error} onRetry={() => first.reload()} what="deliveries" />
      ) : (
        <DataTable<GithubDelivery>
          label="Recent deliveries"
          rows={rows}
          rowKey={(row) => row.id}
          loading={!first.data}
          onRowSelect={(row) => setOpen(row)}
          empty="No deliveries yet. GitHub sends one when the app is installed or code is pushed."
          footer={
            next ? (
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    const page = await apiFetch<GithubDeliveryList>(`/github/apps/${app.id}/deliveries`, { query: { before: next, limit: 25 } })
                    setOlder((current) => [...current, ...page.items])
                    setCursor(page.next_before ?? null)
                  } catch (caught) {
                    notify.error("Couldn’t load older deliveries", { description: errorMessage(caught) })
                  }
                }}
              >
                Load older
              </Button>
            ) : undefined
          }
          columns={[
            { key: "event", header: "Event", cell: (row) => <StackedCell primary={eventLabel(row.event, row.action)} secondary={row.repository ?? undefined} hideSecondaryOnNarrow /> },
            { key: "state", header: "Status", cell: (row) => <Status tone={deliveryTones[row.state] ?? "idle"} label={deliveryLabel(row.state)} /> },
            { key: "result", header: "Result", cell: (row) => row.result || "—", muted: true, hideOnNarrow: true },
            { key: "received", header: "Received", cell: (row) => formatRelative(row.received_at), muted: true, align: "end" },
          ]}
        />
      )}
      {open ? <DeliveryPanel delivery={open} onClose={() => setOpen(null)} onRedelivered={() => invalidate(`/github/apps/${app.id}/deliveries`)} /> : null}
    </>
  )
}

function DeliveryPanel({ delivery, onClose, onRedelivered }: { delivery: GithubDelivery; onClose: () => void; onRedelivered: () => Promise<void> }) {
  const detail = useApi<GithubDelivery>(`/github/deliveries/${delivery.id}`)
  const data = detail.data ?? delivery
  const [pending, setPending] = useState(false)
  return (
    <SidePanel open onOpenChange={(next) => (next ? undefined : onClose())} title={eventLabel(data.event, data.action)} description={formatDateTime(data.received_at)}>
      <div className={styles.stack}>
        <DetailList
          termWidth="8rem"
          items={[
            { term: "Event", value: <span className="mono">{data.action ? `${data.event}.${data.action}` : data.event}</span> },
            { term: "Status", value: <Status tone={deliveryTones[data.state] ?? "idle"} label={deliveryLabel(data.state)} /> },
            { term: "Result", value: data.result || "—" },
            { term: "Delivery ID", value: <span className="mono">{data.delivery_id}</span> },
            { term: "Repository", value: data.repository ?? "—" },
            { term: "Attempts", value: String(data.attempts) },
            { term: "Processed", value: data.processed_at ? formatDateTime(data.processed_at) : "—" },
          ]}
        />
        <div>
          <Button
            pending={pending}
            onClick={async () => {
              setPending(true)
              try {
                await api.post(`/github/deliveries/${delivery.id}/redeliver`)
                notify.success("Processing it again")
                await Promise.all([onRedelivered(), detail.reload()])
              } catch (caught) {
                notify.error("Couldn’t process it again", { description: errorMessage(caught) })
              } finally {
                setPending(false)
              }
            }}
          >
            Process again
          </Button>
        </div>
        <h3 className={styles.fileLabel}>Contents</h3>
        {detail.error ? (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="the contents" />
        ) : detail.data ? (
          <pre className={styles.payload} tabIndex={0} aria-label="Contents">
            {JSON.stringify(detail.data.payload ?? null, null, 2)}
          </pre>
        ) : (
          <SkeletonLines lines={6} label="Loading the contents…" />
        )}
      </div>
    </SidePanel>
  )
}

function Credentials({ app }: { app: GithubApp }) {
  const [dialog, setDialog] = useState<"key" | "secret" | null>(null)
  const [pem, setPem] = useState("")
  const [secret, setSecret] = useState("")
  const [errors, setErrors] = useState<Record<string, string>>({})
  const submit = async (body: { private_key?: string; webhook_secret?: string }, done: string) => {
    setErrors({})
    try {
      await api.put(`/github/apps/${app.id}/credentials`, body)
      announce(done)
      setPem("")
      setSecret("")
    } catch (caught) {
      const byField = fieldErrors(caught)
      if (Object.keys(byField).length === 0) throw caught
      setErrors(byField)
      return { refused: caught }
    }
  }
  return (
    <Section id="credentials" title="Credentials" layout="aside" description="Kubeify never shows them again. Generate the new value on GitHub first.">
      <div className={styles.actions}>
        <Button onClick={() => setDialog("key")}>Replace private key…</Button>
        <Button onClick={() => setDialog("secret")}>Replace webhook secret…</Button>
      </div>
      <TaskDialog
        open={dialog === "key"}
        onOpenChange={(open) => setDialog(open ? "key" : null)}
        title="Replace the private key"
        description="Generate a new private key on GitHub, then paste or choose it here. Delete the old key on GitHub afterwards."
        submitLabel="Replace private key"
        submitDisabled={!pem.trim()}
        onSubmit={() => submit({ private_key: pem }, "Private key replaced")}
      >
        <PemField label="New private key" value={pem} onChange={setPem} error={errors.private_key} />
      </TaskDialog>
      <TaskDialog
        open={dialog === "secret"}
        onOpenChange={(open) => setDialog(open ? "secret" : null)}
        title="Replace the webhook secret"
        description="Change the secret in the app’s webhook settings on GitHub, then enter the same value here."
        submitLabel="Replace webhook secret"
        submitDisabled={!secret}
        onSubmit={() => submit({ webhook_secret: secret }, "Webhook secret replaced")}
      >
        <FormField label="New webhook secret" error={errors.webhook_secret}>
          <TextInput type="password" value={secret} onValueChange={(value: string) => setSecret(value)} autoComplete="new-password" required />
        </FormField>
      </TaskDialog>
    </Section>
  )
}
