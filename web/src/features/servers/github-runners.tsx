"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { ConfirmDialog } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { DataTable } from "@/components/ui/data-table"
import { CheckboxField, FormField, NumberField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { SaveBar } from "@/components/ui/save-bar"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { Tag } from "@/components/ui/tag"
import { saved } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import shared from "@/features/shared/screens.module.css"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { GithubApp, GithubInstallation, GithubRepositoryView, GithubRunnerSettings, ItemList, Server, SetGithubRunnerSettings } from "@/lib/api/types"
import { setCached, useApi, usePolling } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { POLL_MS } from "./model"

type Repository = GithubRunnerSettings["repositories"][number]

function repositoryKey(repo: Repository) {
  return `${repo.installation_id}/${repo.repository_id}`
}

const transferMessages: Record<string, string> = {
  saved: "Uploaded snapshot",
  restored: "Restored snapshot",
  miss: "Started without a snapshot",
  busy: "Cache busy, transfer skipped",
  too_large: "Upload skipped. Reduce the cache to 64 MiB compressed and 512 MiB unpacked.",
  save_failed: "Upload failed",
  restore_failed: "Restore failed",
}

function SnapshotStatus({ repo }: { repo?: Repository }) {
  if (!repo) return null
  const size = repo.snapshot_bytes
  const outcome = repo.snapshot_outcome && transferMessages[repo.snapshot_outcome]
  const summary = size == null ? "No shared snapshot" : size < 1048576
    ? `${Math.ceil(size / 1024)} KiB shared snapshot`
    : `${(size / 1048576).toFixed(1)} MiB shared snapshot`
  return (
    <div className={shared.muted}>
      {summary}{repo.snapshot_saved_at ? ` · ${formatRelative(repo.snapshot_saved_at)}` : null}
      {outcome ? <div>Last transfer · {outcome} · {formatRelative(repo.snapshot_reported_at)}</div> : null}
    </div>
  )
}

export function GithubRunnersSection({ server }: { server: Server }) {
  const path = `/servers/${server.id}/github-runners`
  const { data, error, reload } = useApi<GithubRunnerSettings>(path)
  usePolling(path, POLL_MS)
  return (
    <Section
      id="github-runners"
      title="GitHub Actions runners"
      layout="aside"
      description="Kubeify spreads jobs across the servers that have this turned on. Each job runs in a fresh, isolated container, without sudo and without access to the server’s Docker."
    >
      {error ? <LoadError error={error} onRetry={reload} what="runner settings" /> : null}
      {data ? (
        <RunnerForm
          key={JSON.stringify([
            server.id, data.enabled, data.slots, data.cache_enabled, data.shared_cache_enabled,
            data.docker_cache_enabled, data.services_enabled, data.allow_public,
            data.repositories.map((repo) => [repositoryKey(repo), repo.full_name, repo.private]),
            data.hidden_repositories, data.can_edit_repositories,
          ])}
          server={server}
          path={path}
          settings={data}
        />
      ) : !error ? (
        <SkeletonLines lines={2} label="Loading runner settings…" />
      ) : null}
    </Section>
  )
}

function RunnerForm({ server, path, settings }: { server: Server; path: string; settings: GithubRunnerSettings }) {
  const { org, permissions } = useWorkspace()
  const [enabled, setEnabled] = useState(settings.enabled)
  const [slots, setSlots] = useState<number | null>(settings.slots)
  const [cache, setCache] = useState(settings.cache_enabled)
  const [sharedCache, setSharedCache] = useState(settings.shared_cache_enabled)
  const [dockerCache, setDockerCache] = useState(settings.docker_cache_enabled)
  const [services, setServices] = useState(settings.services_enabled)
  const [allowPublic, setAllowPublic] = useState(settings.allow_public)
  const [selected, setSelected] = useState(settings.repositories)
  const [clearing, setClearing] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const hidden = settings.hidden_repositories > 0
  const dedicatedElsewhere = server.dedicated_org_id && server.dedicated_org_id !== org?.id
  const canAdd = org && permissions.can("provider:manage") && !dedicatedElsewhere
  // The current organization controls additions. The API checks every saved
  // repository's organization before allowing edits to the existing list.
  const canEdit = !hidden && settings.can_edit_repositories && (canAdd || settings.repositories.length > 0)
  const hasPublic = selected.some((repo) => !repo.private)
  const hasPrivate = selected.some((repo) => repo.private)
  const memory = server.facts?.memory_total_bytes ?? 0
  const maxSlots = memory > 0 ? Math.min(8, Math.floor(memory / (4 * 1024 ** 3))) : 8
  // A poll can change the active count without changing the saved grant list.
  const savedRepos = new Map(settings.repositories.map((repo) => [repositoryKey(repo), repo]))
  const changedRepos = selected.length !== savedRepos.size || selected.some((repo) => !savedRepos.has(repositoryKey(repo)))
  const changed = enabled !== settings.enabled || (enabled && (
    slots !== settings.slots || cache !== settings.cache_enabled || sharedCache !== settings.shared_cache_enabled ||
    dockerCache !== settings.docker_cache_enabled || services !== settings.services_enabled ||
    allowPublic !== settings.allow_public || changedRepos
  ))
  const showSave = (enabled && canEdit) || (!enabled && settings.enabled)
  const dirty = showSave && changed
  // What stops a changed form from being saved yet, in words.
  const blocker = !enabled
    ? null
    : !canEdit
      ? null
      : selected.length === 0
        ? "Add at least one repository before saving."
        : hasPublic && !allowPublic
          ? "Remove the public repositories, or allow them, before saving."
          : slots === null || slots > maxSlots
            ? "Set a job limit that fits this server’s memory."
            : null
  const saveDisabled = enabled && (!canEdit || blocker !== null)
  const cacheChoices = [cache, sharedCache, dockerCache, services].filter(Boolean).length
  const discard = () => {
    setEnabled(settings.enabled)
    setSlots(settings.slots)
    setCache(settings.cache_enabled)
    setSharedCache(settings.shared_cache_enabled)
    setDockerCache(settings.docker_cache_enabled)
    setServices(settings.services_enabled)
    setAllowPublic(settings.allow_public)
    setSelected(settings.repositories)
    setError(null)
  }
  const repositoryTable = selected.length ? (
    <DataTable
      dense
      virtualize={false}
      label="Allowed repositories"
      rows={selected}
      rowKey={repositoryKey}
      columns={[
        {
          key: "name",
          header: "Allowed repositories",
          cell: (repo) => (
            <>
              <span className={shared.row}>
                <span className="mono">{repo.full_name}</span>
                {repo.private ? null : <Tag>Public</Tag>}
              </span>
              {settings.shared_cache_enabled && repo.private ? <SnapshotStatus repo={savedRepos.get(repositoryKey(repo))} /> : null}
            </>
          ),
        },
        ...(canEdit ? [{
          key: "remove",
          header: "",
          align: "end" as const,
          cell: (repo: Repository) => (
            <Button variant="ghost" size="sm" disabled={saving} aria-label={`Remove ${repo.full_name}`} onClick={() => setSelected(selected.filter((item) => item !== repo))}>
              Remove
            </Button>
          ),
        }] : []),
      ]}
    />
  ) : null
  return (
    <div className={shared.form}>
      <CheckboxField
        label="Run GitHub Actions on this server"
        checked={enabled}
        onCheckedChange={setEnabled}
        disabled={saving || (!settings.enabled && !canEdit)}
        description={
          !enabled && settings.enabled
            ? "Turning it off stops new jobs and clears the repository list. Jobs already running can finish."
            : dedicatedElsewhere
              ? "Switch to the organization this server is exclusive to before adding repositories."
              : !permissions.loading && !canAdd
                ? "Ask an organization admin for permission to manage GitHub."
                : undefined
        }
      />
      {settings.enabled || settings.active > 0 ? (
        <Status live tone={settings.active ? "progress" : "idle"} label={`${settings.active} active ${settings.active === 1 ? "runner" : "runners"}`} />
      ) : null}
      {settings.cleanup_pending ? (
        <Status live tone="progress" label={settings.active ? "Clean-up waiting for jobs to finish" : "Clean-up pending"} />
      ) : settings.enabled && settings.docker_cache_enabled ? (
        <Status live tone={settings.docker_ready ? "success" : "idle"} label={settings.docker_ready ? "Docker builder ready" : "Waiting for the Docker builder to be checked"} />
      ) : null}
      {!settings.cleanup_pending && settings.enabled && settings.services_enabled ? (
        <Status live tone={settings.services_ready ? "success" : "idle"} label={settings.services_ready ? "Service containers ready" : "Waiting for service containers to be checked"} />
      ) : null}
      {settings.last_error ? (
        <Notice title="Runner problem" tone="danger" live>
          {settings.last_error}
        </Notice>
      ) : null}
      {enabled && server.is_control_plane ? (
        <Notice title="This server runs Kubeify itself" tone="warning">
          Jobs compete with Kubeify for resources, and a compromised workflow could put this whole Kubeify at risk. Prefer a separate server for runners.
        </Notice>
      ) : null}
      {enabled && (hidden || !settings.can_edit_repositories) ? (
        <>
          <Notice title={hidden ? "Some repositories are hidden" : "Repository settings are read-only"} tone="warning">
            You can turn runners off here. To change this list or clear caches, you need permission to manage GitHub in every selected repository’s organization.
          </Notice>
          {repositoryTable}
        </>
      ) : enabled && canEdit ? (
        <>
          <Notice dot={false} title="Only allow repositories you trust">
            Workflows can run code from forks and change caches that later jobs use. They may also reach your private network when this server’s firewall isn’t managed by Kubeify.
          </Notice>
          <CheckboxField
            label="Allow public repositories"
            description="Anyone can submit code to a public repository. Turning this off removes public ones from the list."
            checked={allowPublic}
            disabled={saving}
            onCheckedChange={(checked) => {
              setAllowPublic(checked)
              if (!checked) setSelected(selected.filter((repo) => repo.private))
            }}
          />
          {allowPublic ? (
            <Notice title="Public workflows can run untrusted code" tone="warning">
              Review contributions from forks before running them on this server. Public repositories can’t use saved caches, Docker builds or service containers.
            </Notice>
          ) : hasPublic ? (
            <Notice title="A selected repository is now public" tone="warning">
              Remove it, or allow public repositories, before saving.
            </Notice>
          ) : null}
          {repositoryTable}
          {canAdd ? <AddRepository key={org.id} orgId={org.id} selected={selected} allowPublic={allowPublic} onAdd={(repo) => setSelected([...selected, repo])} disabled={saving} /> : null}
          <FormField
            label="Jobs at once"
            description={`Each job can use up to 2 CPUs and 4 GiB of memory, so this server can run at most ${maxSlots} ${maxSlots === 1 ? "job" : "jobs"} at once.`}
            error={maxSlots === 0 ? "This server needs at least 4 GiB of memory to run jobs." : slots !== null && slots > maxSlots ? "Lower the job limit to fit this server’s memory." : undefined}
          >
            <NumberField value={slots} min={1} max={Math.max(1, maxSlots)} step={1} unit="jobs" stepper disabled={saving || maxSlots === 0} onValueChange={setSlots} />
          </FormField>
          <Disclosure title="Caches, Docker builds and service containers" summary={cacheChoices > 0 ? `${cacheChoices} on` : "All off"} defaultOpen={cacheChoices > 0}>
            <CheckboxField
              label="Keep a local package cache"
              checked={hasPrivate && cache}
              disabled={saving || !hasPrivate}
              onCheckedChange={setCache}
              description={
                <>
                  {sharedCache ? "Paused while sharing across servers is on. " : null}Jobs from the same private repository reuse <code className="mono">$KUBEIFY_CACHE_DIR</code> on this server and slot. Never cache secrets. Turning this off deletes saved caches once active jobs finish.
                </>
              }
            />
            <CheckboxField
              label="Share package caches across servers"
              checked={hasPrivate && sharedCache}
              disabled={saving || !hasPrivate}
              onCheckedChange={setSharedCache}
              description={
                <>
                  Saves and restores <code className="mono">$KUBEIFY_CACHE_DIR</code> across servers for the same private repository, instead of the local cache. Snapshots last 7 days and hold up to 64 MiB compressed. Only turn this on for trusted workflows on all branches.
                </>
              }
            />
            <CheckboxField
              label="Enable Docker builds and layer caching"
              checked={hasPrivate && dockerCache}
              disabled={saving || !hasPrivate}
              onCheckedChange={setDockerCache}
              description={
                <>
                  Use <code className="mono">runs-on: kubeify-docker</code> in private repositories. Every step can control the job’s own Docker builder. Layers are shared across branches of the same repository and slot. Needs Linux user namespaces.
                </>
              }
            />
            <CheckboxField
              label="Enable Docker service containers"
              checked={hasPrivate && services}
              disabled={saving || !hasPrivate}
              onCheckedChange={setServices}
              description={
                <>
                  Use <code className="mono">runs-on: kubeify-services</code> with <code className="mono">services:</code> in trusted private repositories, and reach published ports on <code className="mono">127.0.0.1</code>. The runner and its Docker engine each get half the slot’s resources. Needs Linux user namespaces and <code className="mono">/dev/net/tun</code>.
                </>
              }
            />
          </Disclosure>
          <p className={shared.muted}>
            In workflows, use <code className="mono">runs-on: kubeify</code> as the only runner label. The GitHub App needs Administration (write), Actions (read) and the <code className="mono">workflow_job</code> event.{" "}
            <Link className="link" href={"/settings/integrations/github" as Route}>
              GitHub settings
            </Link>
            {permissions.can("org:read") ? (
              <> · <Link className="link" href={"/settings/integrations/github/analytics" as Route}>CI analytics</Link></>
            ) : null}
          </p>
        </>
      ) : null}
      {clearing ? (
        <ConfirmDialog
          open
          onOpenChange={setClearing}
          title="Clear runner caches?"
          description={
            <>
              {settings.shared_cache_enabled ? "Shared snapshots of this server’s repositories are cleared across all participating servers. " : null}
              After active jobs finish, Kubeify deletes saved package caches and Docker layers on {server.name}. Later builds may take longer.
            </>
          }
          confirmLabel="Clear caches"
          onConfirm={async () => {
            setCached(path, await api.post<GithubRunnerSettings>(`${path}/clear-caches`))
            notify.success("Runner caches will be cleared once jobs finish")
            setClearing(false)
          }}
        />
      ) : null}
      {error ? <p className={shared.error} role="alert">{error}</p> : null}
      {dirty && saveDisabled && blocker ? <p className={shared.muted}>{blocker}</p> : null}
      <form
        onSubmit={async (event) => {
          event.preventDefault()
          if (saveDisabled) return
          setSaving(true)
          setError(null)
          try {
            const body: SetGithubRunnerSettings = {
              enabled,
              slots: enabled ? slots ?? settings.slots : settings.slots,
              cache_enabled: enabled && hasPrivate && cache,
              shared_cache_enabled: enabled && hasPrivate && sharedCache,
              docker_cache_enabled: enabled && hasPrivate && dockerCache,
              services_enabled: enabled && hasPrivate && services,
              allow_public: enabled && allowPublic,
              repositories: enabled ? selected.map(({ installation_id, repository_id }) => ({ installation_id, repository_id })) : [],
            }
            setCached(path, await api.put<GithubRunnerSettings>(path, body))
            saved()
          } catch (caught) {
            setError(errorMessage(caught))
          } finally {
            setSaving(false)
          }
        }}
      >
        <SaveBar dirty={dirty} pending={saving} saveDisabled={saveDisabled} saveLabel={enabled ? "Save runners" : "Disable runners"} onDiscard={discard} primary>
          {settings.enabled || settings.cleanup_pending || settings.last_error ? (
            <Button variant="secondary" disabled={saving || !settings.can_edit_repositories || hidden} disabledReason={settings.cleanup_pending ? "They are cleared once running jobs finish." : null} onClick={() => setClearing(true)}>
              Clear runner caches
            </Button>
          ) : null}
        </SaveBar>
      </form>
    </div>
  )
}

// Two GitHub Apps can see the same repository. Only one may have runner permissions.
function AddRepository({ orgId, selected, allowPublic, onAdd, disabled }: {
  orgId: string
  selected: Repository[]
  allowPublic: boolean
  onAdd: (repo: Repository) => void
  disabled: boolean
}) {
  const [choice, setChoice] = useState<string | null>(null)
  const apps = useApi<ItemList<GithubApp>>(`/orgs/${orgId}/github/apps`)
  const installations = useApi<ItemList<GithubInstallation>>(`/orgs/${orgId}/github/installations`)
  const active = installations.data?.items.filter((item) => !item.suspended) ?? []
  const installation = active.length === 1 ? active[0] : active.find((item) => item.id === choice)
  const repos = useApi<ItemList<GithubRepositoryView>>(installation ? `/github/installations/${installation.id}/repositories` : null)
  if (installations.error) return <LoadError error={installations.error} onRetry={installations.reload} what="GitHub installations" />
  if (!installations.data) return <SkeletonLines lines={2} label="Loading GitHub installations…" />
  if (!active.length) return <p className={shared.muted}>Install the GitHub App on at least one repository in this organization first.</p>
  const choices = repos.data?.items.filter((repo) =>
    !repo.archived && (repo.private || allowPublic) && !selected.some((item) => item.installation_id === installation?.id && item.repository_id === repo.repository_id),
  ) ?? []
  return (
    <>
      {active.length > 1 ? (
        <FormField label="GitHub installation">
          <SelectInput
            value={installation?.id ?? null}
            onValueChange={setChoice}
            disabled={disabled}
            options={active.map((item) => ({
              value: item.id,
              label: `${item.account_login} · ${apps.data?.items.find((app) => app.id === item.app_id)?.name ?? item.installation_id}`,
            }))}
          />
        </FormField>
      ) : null}
      {repos.error ? (
        <LoadError error={repos.error} onRetry={repos.reload} what="repositories" />
      ) : installation ? (
        <FormField label="Add a repository" description={selected.length === 0 ? "Add at least one repository to turn runners on." : undefined}>
          <ComboInput
            key={`${installation.id}/${selected.length}`}
            mono
            options={choices.map((repo) => ({ value: String(repo.repository_id), label: repo.full_name, hint: repo.private ? "Private" : "Public" }))}
            placeholder={repos.data ? "Search repositories…" : "Loading…"}
            empty={allowPublic ? "No matching repositories." : "No matching private repositories."}
            disabled={disabled || !repos.data}
            value={null}
            onValueChange={(value) => {
              const repo = choices.find((item) => String(item.repository_id) === value)
              if (repo) onAdd({ installation_id: installation.id, repository_id: repo.repository_id, full_name: repo.full_name, private: repo.private })
            }}
          />
        </FormField>
      ) : null}
    </>
  )
}
