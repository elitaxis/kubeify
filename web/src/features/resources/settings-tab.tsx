"use client"

import type { Route } from "next"
import { useRouter } from "next/navigation"
import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { ConfirmDialog, DestructiveConfirm } from "@/components/ui/dialog"
import { FormField, NumberField, SelectInput, TextInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { SecretValue } from "@/components/ui/secret-value"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { BuildSettings, Resource, ResourceSpec } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { isBuildServer } from "@/features/servers/model"
import { CliBuildTokenDialog } from "./cli-build"
import { CronJobs } from "./cron-jobs"
import { ResourceBackupsSettings } from "@/features/backups/resource-section"
import { BuildCacheSection } from "@/features/builds/cache-panel"
import { FileBrowser } from "./file-browser"
import { UpdatesSection } from "./image-updates"
import { BuildPlanSummary } from "./build-plan"
import { AdvancedSections, AutoscalingSection, ClaimFiles, ClusterPlacement, RolloutSection, SchedulingSection, StorageSection, useKubernetes } from "./kubernetes"
import { repositoryOf } from "./model"
import { RepositoryAccess } from "./repository-access"
import { useResource } from "./resource-screen"
import { draftFromSource, SourceEditor, sourceFromDraft, type SourceDraft } from "./source-fields"
import { errorAt, FilesEditor, HealthEditor, HookEditor, LimitsEditor, pathErrors, PortsEditor, unsealedWithoutContent, VolumesEditor, type FieldErrors, type FileDraft, type RuntimeLimits } from "./spec-fields"
import styles from "./resources.module.css"

const READ_ONLY = "Only people who can change this resource can edit these."

// Saves one section of the spec: PATCH replaces the spec as a whole, so the rest is sent unchanged.
function useSpecSave() {
  const { resource, reload } = useResource()
  const [errors, setErrors] = useState<FieldErrors>({})
  const [pending, setPending] = useState(false)
  const save = async (patch: Partial<ResourceSpec>, extra: { files?: { path: string; content: string }[]; placement?: Resource["placement"] } = {}) => {
    setErrors({})
    setPending(true)
    try {
      await api.patch<Resource>(`/resources/${resource.id}`, { spec: { ...resource.spec, ...patch }, ...extra })
      notify.success("Saved", { description: resource.current_deployment_id ? "It applies with the next deploy." : undefined })
      await Promise.all([reload(), invalidate(`/resources/${resource.id}/deploy/preview`)])
      return true
    } catch (caught) {
      const byPath = pathErrors(caught)
      setErrors(byPath)
      if (Object.keys(byPath).length === 0) notify.error("Couldn’t save", { description: errorMessage(caught) })
      return false
    } finally {
      setPending(false)
    }
  }
  return { save, errors, pending }
}

function SaveRow({ dirty, pending, canEdit, children }: { dirty: boolean; pending: boolean; canEdit: boolean; children?: ReactNode }) {
  if (!canEdit) return null
  return (
    <div className={styles.formActions}>
      <Button type="submit" disabled={!dirty || pending} aria-busy={pending || undefined}>
        Save
      </Button>
      {children}
    </div>
  )
}

export function SettingsTab() {
  const { resource, perms } = useResource()
  const canEdit = perms.can("resource:update")
  const app = resource.kind === "app" || resource.kind === "service"
  const compose = resource.spec.source?.type === "compose"
  const builds = Boolean(resource.spec.source && resource.spec.source.type !== "image")
  const cluster = useKubernetes(resource.id)
  const k8s = cluster.kubernetes && cluster.status ? cluster.status : null
  const k8sKey = `k8s-${resource.updated_at}`
  return (
    <div className={styles.panel}>
      <GeneralSection canEdit={canEdit} />
      {app ? <SourceSection key={`source-${resource.updated_at}`} canEdit={canEdit} /> : null}
      {app && repositoryOf(resource.spec.source) ? <RepositoryAccess canEdit={canEdit} /> : null}
      {app && builds ? <BuildSection key={`build-${resource.updated_at}`} canEdit={canEdit} /> : null}
      {app && builds ? <BuildCacheSection key={`build-cache-${resource.updated_at}`} canEdit={canEdit} /> : null}
      {resource.spec.source?.type === "image" && app ? <RegistrySection canEdit={canEdit} /> : null}
      {k8s ? <ClusterPlacement status={k8s} /> : <PlacementSection key={`placement-${resource.updated_at}`} canEdit={canEdit} />}
      {app && !compose ? <RuntimeSections key={`runtime-${resource.updated_at}`} canEdit={canEdit} /> : null}
      {resource.kind !== "volume" ? <UpdatesSection canEdit={canEdit} kubernetes={Boolean(k8s)} /> : null}
      {k8s && app && !compose ? <RolloutSection key={`rollout-${k8sKey}`} canEdit={canEdit} /> : null}
      {k8s && app && !compose ? <AutoscalingSection key={`autoscaling-${k8sKey}`} canEdit={canEdit} /> : null}
      {k8s && resource.kind !== "volume" ? <SchedulingSection key={`scheduling-${k8sKey}`} canEdit={canEdit} /> : null}
      {k8s ? <StorageSection key={`storage-${k8sKey}`} canEdit={canEdit} /> : null}
      {app && compose ? <LimitsOnly key={`limits-${resource.updated_at}`} canEdit={canEdit} /> : null}
      {perms.can("volume:read") ? k8s ? <ClaimFiles /> : <FileBrowser /> : null}
      {app && !compose ? <FilesSection key={`files-${resource.updated_at}`} canEdit={canEdit} /> : null}
      {resource.kind === "app" || resource.kind === "service" ? <CronJobs /> : null}
      <ResourceBackupsSettings resource={resource} canRead={perms.can("backup:read")} />
      {k8s && resource.kind !== "volume" ? <AdvancedSections canEdit={canEdit} /> : null}
      {perms.can("resource:delete") ? <DangerZone /> : null}
    </div>
  )
}

function GeneralSection({ canEdit }: { canEdit: boolean }) {
  const { resource, reload } = useResource()
  const [name, setName] = useState(resource.name)
  const [slug, setSlug] = useState(resource.slug)
  const [description, setDescription] = useState(resource.description)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [pending, setPending] = useState(false)
  const dirty = name !== resource.name || slug !== resource.slug || description !== resource.description
  return (
    <Section id="general" title="General" description={canEdit ? "Changing the slug changes its host name for other resources." : READ_ONLY} layout="aside">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setPending(true)
          setErrors({})
          try {
            await api.patch(`/resources/${resource.id}`, { name: name.trim(), slug: slug.trim(), description: description.trim() })
            notify.success("Saved")
            await reload()
          } catch (caught) {
            const byPath = pathErrors(caught)
            setErrors(byPath)
            if (Object.keys(byPath).length === 0) notify.error("Couldn’t save", { description: errorMessage(caught) })
          } finally {
            setPending(false)
          }
        }}
      >
        <div className={styles.formRow}>
          <FormField label="Name" error={errorAt(errors, "name")} disabled={!canEdit}>
            <TextInput value={name} onValueChange={(next: string) => setName(next)} disabled={!canEdit} required />
          </FormField>
          <FormField label="Slug" error={errorAt(errors, "slug")} disabled={!canEdit}>
            <TextInput mono value={slug} onValueChange={(next: string) => setSlug(next)} disabled={!canEdit} spellCheck={false} autoCapitalize="off" />
          </FormField>
        </div>
        <FormField label="Description" disabled={!canEdit}>
          <TextInput value={description} onValueChange={(next: string) => setDescription(next)} disabled={!canEdit} />
        </FormField>
        <SaveRow dirty={dirty} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

function SourceSection({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const initial = draftFromSource(resource.spec.source)
  const [draft, setDraft] = useState<SourceDraft>(initial)
  const { save, errors, pending } = useSpecSave()
  const dirty = JSON.stringify(sourceFromDraft(draft)) !== JSON.stringify(sourceFromDraft(initial))
  return (
    <Section id="source" title="Source" description={canEdit ? "Where the image comes from. Changes apply with the next deploy." : READ_ONLY} layout="aside">
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void save({ source: sourceFromDraft(draft) })
        }}
      >
        <fieldset className={`${styles.form} ${styles.bare}`} disabled={!canEdit}>
          <SourceEditor value={draft} onChange={setDraft} errors={errors} environmentId={resource.environment_id} />
        </fieldset>
        <SaveRow dirty={dirty} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

function BuildSection({ canEdit }: { canEdit: boolean }) {
  const { resource, servers } = useResource()
  const build: BuildSettings = resource.spec.build ?? {}
  const [serverId, setServerId] = useState(build.server_id ?? "auto")
  const [cache, setCache] = useState<number | null>(build.cache_mb ?? 4096)
  const [timeout, setTimeoutSeconds] = useState<number | null>(build.timeout_seconds ?? 1800)
  const [platforms, setPlatforms] = useState((build.platforms ?? []).join(", "))
  const [clearing, setClearing] = useState(false)
  const [cliToken, setCliToken] = useState(false)
  // `kubeify build` builds Dockerfile and Git sources (n88).
  const cliBuilds = resource.spec.source?.type === "dockerfile" || resource.spec.source?.type === "git"
  const { save, errors, pending } = useSpecSave()
  const next: BuildSettings = {
    server_id: serverId === "auto" ? null : serverId,
    cache_mb: cache ?? 0,
    timeout_seconds: timeout ?? 1800,
    platforms: platforms
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean),
  }
  const dirty = JSON.stringify(next) !== JSON.stringify({ server_id: build.server_id ?? null, cache_mb: build.cache_mb ?? 4096, timeout_seconds: build.timeout_seconds ?? 1800, platforms: build.platforms ?? [] })
  // Dedicated build servers first; a chosen server that went offline stays
  // listed so the form still shows it.
  const choices = servers
    .filter((server) => !server.removed_at && (server.status === "online" || server.id === build.server_id))
    .sort((a, b) => Number(isBuildServer(b)) - Number(isBuildServer(a)))
  return (
    <Section id="build" title="Build" description="Builds run on a dedicated build server when you have one, else on this app’s own server." layout="aside">
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          // allow_app_server no longer does anything; keep what's stored.
          // Fields this form doesn't edit (the cache location, n87) are kept.
          void save({ build: { ...build, ...next, allow_app_server: build.allow_app_server ?? false } })
        }}
      >
        <FormField label="Build server" error={errorAt(errors, "build/server_id")} disabled={!canEdit}>
          <SelectInput
            options={[
              { value: "auto", label: "Automatic (a build server if you have one, else this app’s server)" },
              ...choices.map((server) => ({ value: server.id, label: isBuildServer(server) ? `${server.name} (build server)` : server.name })),
            ]}
            value={serverId}
            onValueChange={(value) => setServerId(value ?? "auto")}
            disabled={!canEdit}
          />
        </FormField>
        <div className={styles.formRow}>
          <FormField label="Cache (MB)" description="0 turns the cache off." error={errorAt(errors, "build/cache_mb")} disabled={!canEdit}>
            <NumberField value={cache} onValueChange={(value: number | null) => setCache(value)} min={0} step={512} format={{ useGrouping: false }} disabled={!canEdit} />
          </FormField>
          <FormField label="Timeout (s)" error={errorAt(errors, "build/timeout_seconds")} disabled={!canEdit}>
            <NumberField value={timeout} onValueChange={(value: number | null) => setTimeoutSeconds(value)} min={60} max={14400} step={60} format={{ useGrouping: false }} disabled={!canEdit} />
          </FormField>
        </div>
        <FormField
          label="Platforms"
          description="Empty: the platform of the servers it runs on. Each platform builds natively on a server of that platform, in parallel, else by emulation."
          error={errorAt(errors, "build/platforms")}
          disabled={!canEdit}
        >
          <TextInput mono value={platforms} onValueChange={(value: string) => setPlatforms(value)} placeholder="linux/amd64, linux/arm64" disabled={!canEdit} spellCheck={false} />
        </FormField>
        <BuildPlanSummary resourceId={resource.id} updatedAt={resource.updated_at} />
        <SaveRow dirty={dirty} pending={pending} canEdit={canEdit}>
          <Button variant="ghost" onClick={() => setClearing(true)}>
            Clear build cache
          </Button>
          {cliBuilds ? (
            <Button variant="ghost" onClick={() => setCliToken(true)}>
              Build from CLI
            </Button>
          ) : null}
        </SaveRow>
      </form>
      <ConfirmDialog
        open={clearing}
        onOpenChange={setClearing}
        title="Clear the build cache?"
        description="The next build starts from scratch and takes longer. Caches on every server that built this resource are removed."
        confirmLabel="Clear cache"
        onConfirm={async () => {
          await api.post(`/resources/${resource.id}/build-cache/clear`)
          notify.success("Clearing the build cache")
        }}
      />
      {cliToken ? <CliBuildTokenDialog resourceId={resource.id} resourceName={resource.name} onClose={() => setCliToken(false)} /> : null}
    </Section>
  )
}

function RegistrySection({ canEdit }: { canEdit: boolean }) {
  const { resource, reload } = useResource()
  const [server, setServer] = useState(resource.registry?.server ?? "")
  const [username, setUsername] = useState(resource.registry?.username ?? "")
  const [password, setPassword] = useState("")
  const [pending, setPending] = useState(false)
  return (
    <Section
      id="registry"
      title="Registry sign-in"
      description={resource.registry ? `Signed in to ${resource.registry.server} as ${resource.registry.username}. The password is write-only.` : "For private images. The password is stored encrypted and never shown."}
      layout="aside"
    >
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setPending(true)
          try {
            await api.put(`/resources/${resource.id}/registry-credentials`, { server: server.trim() || null, username: username.trim(), password })
            setPassword("")
            notify.success("Registry sign-in saved")
            await reload()
          } catch (caught) {
            notify.error("Couldn’t save the sign-in", { description: errorMessage(caught) })
          } finally {
            setPending(false)
          }
        }}
      >
        <div className={styles.formRow}>
          <FormField label="Registry" disabled={!canEdit}>
            <TextInput mono value={server} onValueChange={(value: string) => setServer(value)} placeholder="ghcr.io" disabled={!canEdit} />
          </FormField>
          <FormField label="User" disabled={!canEdit}>
            <TextInput value={username} onValueChange={(value: string) => setUsername(value)} disabled={!canEdit} />
          </FormField>
          <FormField label={resource.registry ? "New password or token" : "Password or token"} disabled={!canEdit}>
            <TextInput type="password" value={password} onValueChange={(value: string) => setPassword(value)} autoComplete="new-password" disabled={!canEdit} />
          </FormField>
        </div>
        <SaveRow dirty={Boolean(username.trim() && password)} pending={pending} canEdit={canEdit}>
          {resource.registry ? (
            <Button
              variant="ghost"
              onClick={async () => {
                try {
                  await api.delete(`/resources/${resource.id}/registry-credentials`)
                  notify.success("Registry sign-in removed")
                  await reload()
                } catch (caught) {
                  notify.error("Couldn’t remove it", { description: errorMessage(caught) })
                }
              }}
            >
              Remove sign-in
            </Button>
          ) : null}
        </SaveRow>
      </form>
    </Section>
  )
}

function PlacementSection({ canEdit }: { canEdit: boolean }) {
  const { resource, servers } = useResource()
  const [serverId, setServerId] = useState(resource.placement.server_id ?? "auto")
  const { save, errors, pending } = useSpecSave()
  const current = servers.find((server) => server.id === resource.server_id)
  return (
    <Section id="placement" title="Placement" description={current ? `Runs on ${current.name}. Replicas all share one server.` : "Not placed yet."} layout="aside">
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void save({}, { placement: { ...resource.placement, server_id: serverId === "auto" ? null : serverId } })
        }}
      >
        <FormField
          label="Server"
          description={`Moving it redeploys it on the new server; data in volumes doesn’t move.${servers.some(isBuildServer) ? " Dedicated build servers run builds only." : ""}`}
          error={errorAt(errors, "placement/server_id")}
          disabled={!canEdit}
        >
          <SelectInput
            options={[
              { value: "auto", label: "Automatic" },
              ...servers
                .filter((server) => !server.removed_at)
                .map((server) => (isBuildServer(server) ? { value: server.id, label: `${server.name} (build server, builds only)`, disabled: true } : { value: server.id, label: server.name })),
            ]}
            value={serverId}
            onValueChange={(value) => setServerId(value ?? "auto")}
            disabled={!canEdit}
          />
        </FormField>
        <SaveRow dirty={serverId !== (resource.placement.server_id ?? "auto")} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

function limitsOf(spec: ResourceSpec): RuntimeLimits {
  return { replicas: spec.replicas ?? 1, cpu_millicores: spec.limits?.cpu_millicores ?? null, memory_mb: spec.limits?.memory_mb ?? null, restart: spec.restart ?? "unless_stopped" }
}

function RuntimeSections({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const spec = resource.spec
  const [ports, setPorts] = useState(spec.ports ?? [])
  const [health, setHealth] = useState(spec.health_check ?? null)
  const [limits, setLimits] = useState(limitsOf(spec))
  const [volumes, setVolumes] = useState(spec.volumes ?? [])
  const [pre, setPre] = useState(spec.pre_deploy ?? null)
  const [post, setPost] = useState(spec.post_deploy ?? null)
  const portsSave = useSpecSave()
  const healthSave = useSpecSave()
  const limitsSave = useSpecSave()
  const volumesSave = useSpecSave()
  const hooksSave = useSpecSave()
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

  return (
    <>
      <Section id="ports" title="Ports" description={resource.ports.length ? `Host ports in use: ${resource.ports.map((port) => `${port.host_port}→${port.container_port}`).join(", ")}` : "Ports the container listens on."} layout="aside">
        <form
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault()
            void portsSave.save({ ports })
          }}
        >
          <fieldset disabled={!canEdit} className={styles.bare}>
            <PortsEditor value={ports} onChange={setPorts} errors={portsSave.errors} allocated={resource.ports} />
          </fieldset>
          <SaveRow dirty={!same(ports, spec.ports ?? [])} pending={portsSave.pending} canEdit={canEdit} />
        </form>
      </Section>
      <Section id="health" title="Health check" description="New replicas get traffic only once healthy." layout="aside">
        <form
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault()
            void healthSave.save({ health_check: health })
          }}
        >
          <fieldset disabled={!canEdit} className={styles.bare}>
            <HealthEditor value={health} onChange={setHealth} errors={healthSave.errors} defaultPort={ports[0]?.container_port} />
          </fieldset>
          <SaveRow dirty={!same(health, spec.health_check ?? null)} pending={healthSave.pending} canEdit={canEdit} />
        </form>
      </Section>
      <Section id="limits" title="Replicas and limits" description="Use Scale in the page’s menu to change replicas right away." layout="aside">
        <form
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault()
            void limitsSave.save({ replicas: limits.replicas, restart: limits.restart, limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb } })
          }}
        >
          <fieldset disabled={!canEdit} className={styles.bare}>
            <LimitsEditor value={limits} onChange={setLimits} errors={limitsSave.errors} />
          </fieldset>
          <SaveRow dirty={!same(limits, limitsOf(spec))} pending={limitsSave.pending} canEdit={canEdit} />
        </form>
      </Section>
      <Section id="volumes" title="Volumes" description="Named volumes survive deploys." layout="aside">
        <form
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault()
            void volumesSave.save({ volumes })
          }}
        >
          <fieldset disabled={!canEdit} className={styles.bare}>
            <VolumesEditor value={volumes} onChange={setVolumes} errors={volumesSave.errors} />
          </fieldset>
          <SaveRow dirty={!same(volumes, spec.volumes ?? [])} pending={volumesSave.pending} canEdit={canEdit} />
        </form>
      </Section>
      <Section id="hooks" title="Deploy commands" description="A failure aborts the rollout; the previous release keeps serving." layout="aside">
        <form
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault()
            void hooksSave.save({ pre_deploy: pre, post_deploy: post })
          }}
        >
          <fieldset disabled={!canEdit} className={`${styles.form} ${styles.bare}`}>
            <HookEditor label="Before deploy" description="Runs once in a new container before traffic moves." value={pre} onChange={setPre} errors={hooksSave.errors} path="pre_deploy" />
            <HookEditor label="After deploy" description="Runs once after the new replicas are healthy." placeholder={'sh -c "./notify-release"'} value={post} onChange={setPost} errors={hooksSave.errors} path="post_deploy" />
          </fieldset>
          <SaveRow dirty={!same(pre, spec.pre_deploy ?? null) || !same(post, spec.post_deploy ?? null)} pending={hooksSave.pending} canEdit={canEdit} />
        </form>
      </Section>
    </>
  )
}

function LimitsOnly({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const [limits, setLimits] = useState(limitsOf(resource.spec))
  const { save, errors, pending } = useSpecSave()
  return (
    <Section id="limits" title="Limits" description="Ports, volumes, health checks and replicas come from the compose file." layout="aside">
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void save({ limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb } })
        }}
      >
        <LimitsEditor value={limits} onChange={setLimits} errors={errors} showReplicas={false} />
        <SaveRow dirty={JSON.stringify(limits) !== JSON.stringify(limitsOf(resource.spec))} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

function FilesSection({ canEdit }: { canEdit: boolean }) {
  const { resource, perms } = useResource()
  const initial: FileDraft[] = (resource.spec.files ?? []).map((mount) => {
    const view = resource.files.find((file) => file.path === mount.path)
    return { ...mount, content: view?.secret ? "" : (view?.content ?? ""), stored: true, storedSecret: Boolean(view?.secret) }
  })
  const [files, setFiles] = useState(initial)
  const { save, errors: saveErrors, pending } = useSpecSave()
  const [localErrors, setLocalErrors] = useState<FieldErrors>({})
  const errors = { ...saveErrors, ...localErrors }
  const secrets = resource.files.filter((file) => file.secret)
  const dirty = JSON.stringify(files) !== JSON.stringify(initial)
  return (
    <Section id="files" title="File mounts" description="Config files written into the container. Secret contents are write-only here." layout="aside">
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          const unsealed = unsealedWithoutContent(files)
          setLocalErrors(unsealed)
          if (Object.keys(unsealed).length > 0) return
          void save(
            { files: files.map(({ path, secret, mode, uid, gid }) => ({ path, secret, mode, uid, gid })) },
            { files: files.filter((file) => file.path && !(file.secret && file.stored && file.content === "")).map((file) => ({ path: file.path, content: file.content })) },
          )
        }}
      >
        <fieldset className={styles.bare} disabled={!canEdit}>
          <FilesEditor value={files} onChange={setFiles} errors={errors} />
        </fieldset>
        {secrets.length > 0 ? (
          <div className={styles.listEditor}>
            {secrets.map((file) => (
              <div key={file.path} className={styles.inline}>
                <span className="mono">{file.path}</span>
                <SecretValue
                  label={`contents of ${file.path}`}
                  canReveal={perms.can("env:read_secret")}
                  deniedReason="Your role can’t reveal secrets."
                  onReveal={async () => (await api.post<{ content: string }>(`/resources/${resource.id}/files/reveal`, { path: file.path })).content}
                />
              </div>
            ))}
          </div>
        ) : null}
        <SaveRow dirty={dirty} pending={pending} canEdit={canEdit} />
      </form>
    </Section>
  )
}

function DangerZone() {
  const { resource } = useResource()
  const router = useRouter()
  return (
    <Section id="delete-resource" title="Delete" description="You can restore it from the project page for 7 days." layout="aside">
      <div>
        <DestructiveConfirm
          resourceName={resource.slug}
          resourceKind={resource.kind === "database" ? "database" : "resource"}
          actionLabel={`Delete ${resource.kind === "database" ? "database" : resource.kind}`}
          description="It’s soft-deleted: restorable for the recovery window (7 days by default), then removed for good. Here’s what happens now:"
          consequences={[
            "Its containers stop and it stops serving traffic right away.",
            "Its host ports stay reserved until it’s removed for good.",
            "Volumes are kept until then, so restoring brings the data back.",
            "Variables that reference it stop resolving.",
          ]}
          onConfirm={async () => {
            await api.delete(`/resources/${resource.id}`, { confirm: resource.slug })
            notify.success(`Deleted ${resource.name}`, { description: "Restore it from the project page." })
            await invalidate(`/environments/${resource.environment_id}/resources`)
            router.replace(`/projects/${resource.project_id}` as Route)
          }}
        />
      </div>
    </Section>
  )
}
