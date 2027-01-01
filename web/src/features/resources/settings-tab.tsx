import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { saveForm, useAppForm, type SubmitOptions } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { Button } from "@/components/ui/button"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { SaveBar } from "@/components/ui/save-bar"
import { Section } from "@/components/ui/section"
import { SecretValue } from "@/components/ui/secret-value"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { BuildSettings, ImageUpdates, Resource, ResourceSpec } from "@/lib/api/types"
import { invalidate, setCached, useApi } from "@/lib/data"
import { isBuildServer } from "@/features/servers/model"
import { CliBuildTokenDialog } from "./cli-build"
import { CronJobs } from "./cron-jobs"
import { ResourceBackupsSettings } from "@/features/backups/resource-section"
import { canBackUp } from "@/features/backups/schedules"
import { BuildCacheSection } from "@/features/builds/cache-panel"
import { FileBrowser } from "./file-browser"
import { imageTag, imageUpdateChange } from "./image-tag"
import { UpdatesSection, watchesImages } from "./image-updates"
import { BuildPlanSummary } from "./build-plan"
import { AdvancedSections, AutoscalingSection, ClaimFiles, ClusterPlacement, RolloutSection, SchedulingSection, StorageSection, useKubernetes } from "./kubernetes"
import { repositoryOf } from "./model"
import { resourceLink } from "./pages"
import { RepositoryAccess } from "./repository-access"
import { useResource } from "./resource-screen"
import { updateResource, type ResourceChange } from "./update-resource"
import { restoreResource } from "./restore"
import { ProjectTailscaleOnly } from "./tailscale-parts"
import { draftFromSource, SourceEditor, sourceFromDraft } from "./source-fields"
import { errorAt, FilesEditor, HealthEditor, HookEditor, LimitsEditor, pathErrors, PortsEditor, unsealedWithoutContent, VolumesEditor, type FieldErrors, type FileDraft, type RuntimeLimits } from "./spec-fields"
import styles from "./resources.module.css"


// Saves one section of the spec; the rest stays as it is stored (updateResource).
function useSpecSave() {
  const { resource, reload } = useResource()
  const [errors, setErrors] = useState<FieldErrors>({})
  const save = async (patch: (stored: ResourceSpec) => Partial<ResourceSpec>, extra: (stored: Resource) => Pick<ResourceChange, "files" | "placement" | "image_updates"> = () => ({})) => {
    setErrors({})
    try {
      await updateResource(resource.id, (stored) => ({ spec: { ...stored.spec, ...patch(stored.spec) }, ...extra(stored) }))
    } catch (caught) {
      setErrors(pathErrors(caught))
      throw caught
    }
    // It is saved by now: the row says so without waiting for the page to catch up.
    void Promise.all([reload(), invalidate(`/resources/${resource.id}/deploy/preview`)])
  }
  // For saveForm.
  const options = { errorsFor: pathErrors, note: resource.current_deployment_id ? "It applies with the next deploy." : undefined }
  return { save, errors, options }
}

// The errors by path, and under the names of the form's own fields, whose path in the request is another one.
function errorsNamed(paths: Record<string, string>): SubmitOptions["errorsFor"] {
  return (error) => {
    const byPath = pathErrors(error)
    return { ...byPath, ...Object.fromEntries(Object.entries(paths).map(([name, path]) => [name, errorAt(byPath, path)])) }
  }
}

interface GroupDef {
  id: string
  label: string
  // The group's one row already carries the heading (Backups): no heading of its own.
  headless?: boolean
  content: ReactNode
}

export function SettingsTab() {
  const { resource, perms } = useResource()
  const canEdit = perms.can("resource:update")
  const app = resource.kind === "app" || resource.kind === "service"
  const compose = resource.spec.source?.type === "compose"
  const builds = Boolean(resource.spec.source && resource.spec.source.type !== "image")
  const cluster = useKubernetes(resource.id)
  const k8s = cluster.kubernetes && cluster.status ? cluster.status : null
  const volume = resource.kind === "volume"
  const showUpdates = !volume && (watchesImages(resource) || !k8s)
  const showBackups = perms.can("backup:read") && canBackUp(resource)

  const candidates: (GroupDef | null)[] = [
    { id: "basics", label: "Basics", content: <KeepDraft version={resource.updated_at}><GeneralSection canEdit={canEdit} /></KeepDraft> },
    app
      ? {
          id: "runs",
          label: "What it runs",
          content: (
            <>
              <KeepDraft version={resource.updated_at}><SourceSection canEdit={canEdit} /></KeepDraft>
              {repositoryOf(resource.spec.source) ? (
                <div id="repository">
                  <RepositoryAccess canEdit={canEdit} />
                </div>
              ) : null}
              {builds ? <KeepDraft version={resource.updated_at}><BuildSection canEdit={canEdit} /></KeepDraft> : null}
              {builds ? <KeepDraft version={resource.updated_at}><BuildCacheSection canEdit={canEdit} /></KeepDraft> : null}
              {resource.spec.source?.type === "image" ? <RegistrySection canEdit={canEdit} /> : null}
            </>
          ),
        }
      : null,
    !k8s || app
      ? {
          id: "where",
          label: "Where and how much",
          content: (
            <>
              {k8s ? null : <KeepDraft version={resource.updated_at}><PlacementSection canEdit={canEdit} /></KeepDraft>}
              {app && !compose ? <KeepDraft version={resource.updated_at}><RuntimeLimits canEdit={canEdit} /></KeepDraft> : null}
              {app && compose ? <KeepDraft version={resource.updated_at}><LimitsOnly canEdit={canEdit} /></KeepDraft> : null}
            </>
          ),
        }
      : null,
    app && !compose
      ? {
          id: "traffic",
          label: "Traffic and health",
          content: <KeepDraft version={resource.updated_at}><RuntimeTraffic canEdit={canEdit} /></KeepDraft>,
        }
      : null,
    (app && !compose) || perms.can("volume:read")
      ? {
          id: "storage",
          label: "Storage and files",
          content: (
            <>
              {app && !compose ? <KeepDraft version={resource.updated_at}><RuntimeStorage canEdit={canEdit} /></KeepDraft> : null}
              {perms.can("volume:read") ? k8s ? <ClaimFiles /> : <FileBrowser /> : null}
              {app && !compose ? <KeepDraft version={resource.updated_at}><FilesSection canEdit={canEdit} /></KeepDraft> : null}
            </>
          ),
        }
      : null,
    app && !compose ? { id: "hooks", label: "Before and after deploys", content: <KeepDraft version={resource.updated_at}><HooksSection canEdit={canEdit} /></KeepDraft> } : null,
    app ? { id: "jobs", label: "Scheduled jobs", content: <CronJobs bare /> } : null,
    showUpdates ? { id: "updates", label: "Automatic updates", content: <UpdatesSection canEdit={canEdit} kubernetes={Boolean(k8s)} /> } : null,
    showBackups ? { id: "backups", label: "Backups", content: <ResourceBackupsSettings resource={resource} canRead level={3} /> } : null,
    k8s
      ? {
          id: "cluster",
          label: "Cluster options",
          content: (
            <>
              <ClusterPlacement status={k8s} />
              {app && !compose ? <KeepDraft version={resource.updated_at}><RolloutSection canEdit={canEdit} /></KeepDraft> : null}
              {app && !compose ? <KeepDraft version={resource.updated_at}><AutoscalingSection canEdit={canEdit} /></KeepDraft> : null}
              {!volume ? <KeepDraft version={resource.updated_at}><SchedulingSection canEdit={canEdit} /></KeepDraft> : null}
              <KeepDraft version={resource.updated_at}><StorageSection canEdit={canEdit} /></KeepDraft>
              {!volume ? <AdvancedSections canEdit={canEdit} /> : null}
            </>
          ),
        }
      : null,
    perms.can("resource:delete") ? { id: "delete", label: "Delete", content: <DangerZone /> } : null,
  ]
  const groups = candidates.filter((group): group is GroupDef => group !== null)

  const ids = groups.map((group) => group.id)
  const [active, choose] = useActiveGroup(ids)
  useScrollToHash()
  // Where the list is one scrolling line (narrow screens, the panel), keep the current group in view.
  const strip = useRef<HTMLUListElement>(null)
  useEffect(() => {
    const list = strip.current
    const link = list?.querySelector<HTMLElement>('a[aria-current="true"]')
    if (!list || !link || list.scrollWidth <= list.clientWidth) return
    list.scrollTo({ left: link.offsetLeft - (list.clientWidth - link.offsetWidth) / 2, behavior: "smooth" })
  }, [active])

  return (
    <div className={styles.settings}>
      <nav className={styles.settingsNav} aria-label="Settings groups">
        <ul ref={strip}>
          {groups.map((group) => (
            <li key={group.id}>
              <a href={`#settings-${group.id}`} onClick={() => choose(group.id)} aria-current={active === group.id ? "true" : undefined}>
                {group.label}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <div className={styles.settingsBody}>
        <p className={styles.settingsNote}>{canEdit ? "Changes to how it runs apply with the next deploy." : "You can see these settings but not change them."}</p>
        {groups.map((group) => (
          <section
            key={group.id}
            id={`settings-${group.id}`}
            className={styles.settingsGroup}
            data-settings-group={group.id}
            aria-labelledby={group.headless ? undefined : `settings-${group.id}-title`}
            aria-label={group.headless ? group.label : undefined}
          >
            {group.headless ? null : (
              <h2 id={`settings-${group.id}-title`} className={styles.groupTitle}>
                {group.label}
              </h2>
            )}
            <div className={styles.groupRows}>{group.content}</div>
          </section>
        ))}
      </div>
    </div>
  )
}

// The group being read, for the list of groups: the last one that has reached the top of what scrolls (the page under its
// top bar, or the canvas panel). The end of the page can't bring its last groups up there, so there it is the one picked
// from the list, until the person scrolls on, or else the last.
function useActiveGroup(ids: readonly string[]): [string | undefined, (id: string) => void] {
  const [active, setActive] = useState<string | undefined>(ids[0])
  const picked = useRef<string | null>(null)
  const key = ids.join("|")
  useEffect(() => {
    let frame = 0
    const read = () => {
      const groups = key.split("|").flatMap((id) => {
        const element = document.getElementById(`settings-${id}`)
        return element ? [{ id, top: element.getBoundingClientRect().top }] : []
      })
      const first = groups[0]
      if (!first) return
      const panel = document.getElementById(`settings-${first.id}`)?.closest<HTMLElement>("[data-canvas-panel]")
      let scroller: HTMLElement = document.documentElement
      for (let at = panel ? document.getElementById(`settings-${first.id}`)?.parentElement : null; at && panel?.contains(at); at = at.parentElement) {
        if (at.scrollHeight > at.clientHeight && /auto|scroll/.test(getComputedStyle(at).overflowY)) {
          scroller = at
          break
        }
      }
      const page = scroller === document.documentElement
      // The page’s scroll padding is the height of its top bar.
      const top = page ? parseFloat(getComputedStyle(scroller).scrollPaddingTop) || 0 : scroller.getBoundingClientRect().top
      const reached = groups.filter((group) => group.top <= top + 48).at(-1) ?? first
      const atEnd = scroller.scrollHeight > scroller.clientHeight && scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 2
      setActive(atEnd ? (picked.current ?? groups.at(-1)?.id) : reached.id)
    }
    const onScroll = () => {
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(read)
    }
    const onOwnScroll = () => {
      picked.current = null
    }
    onScroll()
    window.addEventListener("scroll", onScroll, { capture: true, passive: true })
    window.addEventListener("resize", onScroll)
    for (const type of ["wheel", "touchmove", "keydown"] as const) window.addEventListener(type, onOwnScroll, { passive: true })
    return () => {
      cancelAnimationFrame(frame)
      window.removeEventListener("scroll", onScroll, { capture: true })
      window.removeEventListener("resize", onScroll)
      for (const type of ["wheel", "touchmove", "keydown"] as const) window.removeEventListener(type, onOwnScroll)
    }
  }, [key])
  const choose = (id: string) => {
    picked.current = id
    setActive(id)
  }
  return [active, choose]
}

// A link to a part of this page (…/settings#repository) lands on it once the sections are there.
function useScrollToHash() {
  useEffect(() => {
    const id = window.location.hash.slice(1)
    if (!id) return
    const timer = window.setTimeout(() => document.getElementById(id)?.scrollIntoView({ block: "start" }), 300)
    return () => window.clearTimeout(timer)
  }, [])
}

function GeneralSection({ canEdit }: { canEdit: boolean }) {
  const { resource, reload } = useResource()
  const form = useAppForm({
    defaultValues: { name: resource.name, slug: resource.slug, description: resource.description },
    onSubmit: async ({ value }) => {
      await updateResource(resource.id, () => ({ name: value.name.trim(), slug: value.slug.trim(), description: value.description.trim() }))
      void reload()
    },
  })
  const { name, slug, description } = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = name !== resource.name || slug !== resource.slug || description !== resource.description
  return (
    <Section id="general" title="Name and description" layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, { errorsFor: pathErrors })}>
        <div className={styles.formPair}>
          <form.AppField name="name">{(field) => <field.Text label="Name" disabled={!canEdit} required />}</form.AppField>
          <form.AppField name="slug">
            {(field) => (
              <field.Text
                label="Short name"
                description={resource.kind === "volume" ? "Apps that use this storage refer to it by this name. If you change it, update those apps." : "Other apps connect to it by this name. If you change it, update the apps that use it."}
                mono
                disabled={!canEdit}
                spellCheck={false}
                autoCapitalize="off"
              />
            )}
          </form.AppField>
        </div>
        <form.AppField name="description">{(field) => <field.Text label="Description" disabled={!canEdit} />}</form.AppField>
        <SaveBar dirty={dirty} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

function SourceSection({ canEdit }: { canEdit: boolean }) {
  const { resource, perms } = useResource()
  const initial = draftFromSource(resource.spec.source)
  const key = `/resources/${resource.id}/image-updates`
  const watch = useApi<ImageUpdates>(key)
  const watchedEnabled = watch.data?.enabled
  const mayWatch = canEdit && perms.can("deploy:create")
  const canWatch = mayWatch && Boolean(watch.data)
  const changed = (source: typeof initial) => JSON.stringify(sourceFromDraft(source)) !== JSON.stringify(sourceFromDraft(initial))
  const needsWatchToPin = (source: typeof initial) => mayWatch && !watch.data && source.type === "image" && changed(source) && imageTag(source.image).pinned
  const updates = (source: typeof initial) => {
    if (!canWatch) return undefined
    if (source.type === "image") return imageUpdateChange(source.image, source.imageUpdates, watchedEnabled, changed(source))
    return source.imageUpdates === false && watchedEnabled ? { enabled: false } : undefined
  }
  const { save, errors, options } = useSpecSave()
  const form = useAppForm({
    defaultValues: { source: initial },
    onSubmit: async ({ value }) => {
      if (needsWatchToPin(value.source)) throw new Error("Automatic update settings haven’t loaded yet. Try again before pinning this image.")
      const image_updates = updates(value.source)
      if (changed(value.source)) {
        await save(() => ({ source: sourceFromDraft(value.source) }), () => ({ image_updates }))
      } else if (image_updates) {
        // A watch-only change takes effect immediately. Leave the stored spec alone.
        setCached(key, await api.put<ImageUpdates>(key, image_updates))
        if (form.state.values.source === value.source) form.reset()
      }
    },
  })
  useEffect(() => {
    if (watchedEnabled !== undefined && form.state.values.source.imageUpdates === watchedEnabled) {
      form.setFieldValue("source", (current) => (current.imageUpdates === watchedEnabled ? { ...current, imageUpdates: null } : current))
    }
  }, [form, watchedEnabled])
  const draft = useSelector(form.store, (state) => state.values.source)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const waitingWatch = needsWatchToPin(draft)
  const dirty = changed(draft) || Boolean(updates(draft))
  return (
    <Section id="source" title="Source" layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, changed(draft) ? options : { ...options, note: undefined })}>
        <fieldset className={`${styles.form} ${styles.bare}`} disabled={!canEdit}>
          <SourceEditor
            canWatch={canWatch}
            watching={watchedEnabled}
            value={draft}
            onChange={(next) => form.setFieldValue("source", next)}
            errors={errors}
            environmentId={resource.environment_id}
          />
        </fieldset>
        {waitingWatch ? (
          <div className={styles.formActions}>
            <p className={styles.note}>
              {watch.error
                ? "Couldn’t load automatic update settings before pinning this image."
                : "Loading automatic update settings before pinning this image…"}
            </p>
            {watch.error ? (
              <Button type="button" size="sm" variant="secondary" onClick={() => void watch.reload()}>
                Retry
              </Button>
            ) : null}
          </div>
        ) : null}
        <SaveBar dirty={dirty} pending={pending} canEdit={canEdit} saveDisabled={waitingWatch} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

interface BuildDraft {
  server_id: string
  timeout_seconds: number | null
  platforms: string
}

const buildFromDraft = (draft: BuildDraft): BuildSettings => ({
  server_id: draft.server_id === "auto" ? null : draft.server_id,
  timeout_seconds: draft.timeout_seconds ?? 1800,
  platforms: draft.platforms
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean),
})

const buildErrors = errorsNamed({ server_id: "build/server_id", timeout_seconds: "build/timeout_seconds", platforms: "build/platforms" })

function BuildSection({ canEdit }: { canEdit: boolean }) {
  const { resource, servers } = useResource()
  const build: BuildSettings = resource.spec.build ?? {}
  const [cliToken, setCliToken] = useState(false)
  // `kubeify build` builds Dockerfile and Git sources (n88).
  const cliBuilds = resource.spec.source?.type === "dockerfile" || resource.spec.source?.type === "git"
  const { save, options } = useSpecSave()
  const defaultValues: BuildDraft = { server_id: build.server_id ?? "auto", timeout_seconds: build.timeout_seconds ?? 1800, platforms: (build.platforms ?? []).join(", ") }
  const form = useAppForm({
    defaultValues,
    // allow_app_server no longer does anything; keep what's stored.
    // Fields this form doesn't edit (the cache size and location, n87) are kept.
    onSubmit: ({ value }) =>
      save(({ build: stored }) => ({ build: { ...stored, ...buildFromDraft(value), cache_mb: stored?.cache_mb ?? 4096, allow_app_server: stored?.allow_app_server ?? false } })),
  })
  const draft = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = JSON.stringify(buildFromDraft(draft)) !== JSON.stringify({ server_id: build.server_id ?? null, timeout_seconds: build.timeout_seconds ?? 1800, platforms: build.platforms ?? [] })
  // Dedicated build servers first; a chosen server that went offline stays
  // listed so the form still shows it.
  const choices = servers
    .filter((server) => !server.removed_at && (server.status === "online" || server.id === build.server_id))
    .sort((a, b) => Number(isBuildServer(b)) - Number(isBuildServer(a)))
  return (
    <Section id="build" title="Build" layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, { ...options, errorsFor: buildErrors })}>
        <div className={styles.formPair}>
          <form.AppField name="server_id">
            {(field) => (
              <field.Select
                label="Build server"
                description="Automatic uses a dedicated build server when there is one."
                options={[
                  { value: "auto", label: "Automatic" },
                  ...choices.map((server) => ({ value: server.id, label: isBuildServer(server) ? `${server.name} (build server)` : server.name })),
                ]}
                fallback="auto"
                disabled={!canEdit}
              />
            )}
          </form.AppField>
          <form.AppField name="timeout_seconds">
            {(field) => <field.Number label="Time limit" unit="seconds" min={60} max={14400} step={60} format={{ useGrouping: false }} disabled={!canEdit} />}
          </form.AppField>
        </div>
        <form.AppField name="platforms">
          {(field) => (
            <field.Text
              label="Platforms"
              description="Leave empty to build for the servers it runs on. Each platform builds on a server of that platform if there is one, otherwise by emulation, which is slower."
              mono
              placeholder="linux/amd64, linux/arm64"
              disabled={!canEdit}
              spellCheck={false}
            />
          )}
        </form.AppField>
        <BuildPlanSummary resourceId={resource.id} updatedAt={resource.updated_at} />
        <SaveBar dirty={dirty} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()}>
          {cliBuilds ? (
            <Button variant="ghost" onClick={() => setCliToken(true)}>
              Build from the command line
            </Button>
          ) : null}
        </SaveBar>
      </form>
      {cliToken ? <CliBuildTokenDialog resourceId={resource.id} resourceName={resource.name} onClose={() => setCliToken(false)} /> : null}
    </Section>
  )
}

function RegistrySection({ canEdit }: { canEdit: boolean }) {
  const { resource, reload } = useResource()
  const form = useAppForm({
    defaultValues: { server: resource.registry?.server ?? "", username: resource.registry?.username ?? "", password: "" },
    onSubmit: async ({ value }) => {
      await api.put(`/resources/${resource.id}/registry-credentials`, { server: value.server.trim() || null, username: value.username.trim(), password: value.password })
      form.setFieldValue("password", "")
      void reload()
    },
  })
  const { username, password } = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  return (
    <Section
      id="registry"
      title="Image registry sign-in"
      description={resource.registry ? `Signed in to ${resource.registry.server} as ${resource.registry.username}.` : "For private images. The password is stored encrypted and never shown."}
      layout="aside"
      level={3}
    >
      {/* What is wrong is said on the row. */}
      <form className={styles.form} onSubmit={saveForm(form, { errorsFor: () => ({}) })}>
        <div className={styles.formRow}>
          <form.AppField name="server">{(field) => <field.Text label="Registry" mono placeholder="ghcr.io" disabled={!canEdit} />}</form.AppField>
          <form.AppField name="username">{(field) => <field.Text label="Username" disabled={!canEdit} />}</form.AppField>
          <form.AppField name="password">
            {(field) => <field.Text label={resource.registry ? "New password or token" : "Password or token"} type="password" autoComplete="new-password" disabled={!canEdit} />}
          </form.AppField>
        </div>
        <SaveBar dirty={Boolean(username.trim() && password)} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()}>
          {resource.registry ? (
            <Button
              variant="ghost"
              onClick={async () => {
                try {
                  await api.delete(`/resources/${resource.id}/registry-credentials`)
                  announce("Image registry sign-in removed")
                  await reload()
                } catch (caught) {
                  notify.error("Couldn’t remove it", { description: errorMessage(caught) })
                }
              }}
            >
              Remove sign-in
            </Button>
          ) : null}
        </SaveBar>
      </form>
    </Section>
  )
}

const placementErrors = errorsNamed({ server_id: "placement/server_id" })

function PlacementSection({ canEdit }: { canEdit: boolean }) {
  const { resource, servers } = useResource()
  const { save, options } = useSpecSave()
  const stored = resource.placement.server_id ?? "auto"
  const form = useAppForm({
    defaultValues: { server_id: stored },
    onSubmit: ({ value }) => save(() => ({}), ({ placement }) => ({ placement: { ...placement, server_id: value.server_id === "auto" ? null : value.server_id } })),
  })
  const serverId = useSelector(form.store, (state) => state.values.server_id)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const current = servers.find((server) => server.id === resource.server_id)
  return (
    <Section id="placement" title="Server" description={current ? `Runs on ${current.name}.` : "Not placed on a server yet."} layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, { ...options, errorsFor: placementErrors })}>
        <form.AppField name="server_id">
          {(field) => (
            <field.Select
              label="Server"
              description={`Moving it redeploys it on the new server. Data in storage volumes doesn’t move.${servers.some(isBuildServer) ? " Dedicated build servers only run builds." : ""}`}
              options={[
                { value: "auto", label: "Automatic" },
                ...servers
                  .filter((server) => !server.removed_at)
                  .map((server) => (isBuildServer(server) ? { value: server.id, label: `${server.name} (build server, builds only)`, disabled: true } : { value: server.id, label: server.name })),
              ]}
              fallback="auto"
              disabled={!canEdit}
            />
          )}
        </form.AppField>
        <SaveBar dirty={serverId !== stored} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

function limitsOf(spec: ResourceSpec): RuntimeLimits {
  return { replicas: spec.replicas ?? 1, cpu_millicores: spec.limits?.cpu_millicores ?? null, memory_mb: spec.limits?.memory_mb ?? null, restart: spec.restart ?? "unless_stopped" }
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

function RuntimeLimits({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const stored = limitsOf(resource.spec)
  const { save, errors, options } = useSpecSave()
  const form = useAppForm({
    defaultValues: { limits: stored },
    onSubmit: ({ value: { limits } }) => save(() => ({ replicas: limits.replicas, restart: limits.restart, limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb } })),
  })
  const limits = useSelector(form.store, (state) => state.values.limits)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  return (
    <Section id="limits" title="Copies and limits" description="To change the number of copies right away, use Scale in the page’s menu." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <fieldset disabled={!canEdit} className={styles.bare}>
          <LimitsEditor value={limits} onChange={(next) => form.setFieldValue("limits", next)} errors={errors} />
        </fieldset>
        <SaveBar dirty={!same(limits, stored)} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

// Ports and the health check: what traffic reaches the app and when it counts as ready for it.
function RuntimeTraffic({ canEdit }: { canEdit: boolean }) {
  const { resource, project } = useResource()
  const spec = resource.spec
  const portsSave = useSpecSave()
  const healthSave = useSpecSave()
  const portsForm = useAppForm({
    defaultValues: { ports: spec.ports ?? [] },
    onSubmit: ({ value }) => portsSave.save(() => ({ ports: value.ports })),
  })
  const healthForm = useAppForm({
    defaultValues: { health_check: spec.health_check ?? null },
    onSubmit: ({ value }) => healthSave.save(() => ({ health_check: value.health_check })),
  })
  const ports = useSelector(portsForm.store, (state) => state.values.ports)
  const savingPorts = useSelector(portsForm.store, (state) => state.isSubmitting)
  const health = useSelector(healthForm.store, (state) => state.values.health_check)
  const savingHealth = useSelector(healthForm.store, (state) => state.isSubmitting)
  return (
    <>
      <Section id="ports" title="Ports" description={resource.ports.length ? `Open to the internet on ${resource.ports.map((port) => port.host_port).join(", ")}.` : undefined} layout="aside" level={3}>
        <form className={styles.form} onSubmit={saveForm(portsForm, portsSave.options)}>
          <fieldset disabled={!canEdit} className={styles.bare}>
            <PortsEditor value={ports} onChange={(next) => portsForm.setFieldValue("ports", next)} errors={portsSave.errors} allocated={resource.ports} publishBlocked={project?.tailscale_only ? <ProjectTailscaleOnly project={project} what="Ports can’t be opened to the internet" /> : undefined} />
          </fieldset>
          <SaveBar dirty={!same(ports, spec.ports ?? [])} pending={savingPorts} canEdit={canEdit} onDiscard={() => portsForm.reset()} />
        </form>
      </Section>
      <Section id="health" title="Health check" description="New copies get traffic only once they are healthy." layout="aside" level={3}>
        <form className={styles.form} onSubmit={saveForm(healthForm, healthSave.options)}>
          <fieldset disabled={!canEdit} className={styles.bare}>
            <HealthEditor value={health} onChange={(next) => healthForm.setFieldValue("health_check", next)} errors={healthSave.errors} defaultPort={ports[0]?.container_port} />
          </fieldset>
          <SaveBar dirty={!same(health, spec.health_check ?? null)} pending={savingHealth} canEdit={canEdit} onDiscard={() => healthForm.reset()} />
        </form>
      </Section>
    </>
  )
}

function RuntimeStorage({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const stored = resource.spec.volumes ?? []
  const { save, errors, options } = useSpecSave()
  const form = useAppForm({
    defaultValues: { volumes: stored },
    onSubmit: ({ value }) => save(() => ({ volumes: value.volumes })),
  })
  const volumes = useSelector(form.store, (state) => state.values.volumes)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  return (
    <Section id="volumes" title="Storage volumes" description="Kept between deploys." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <fieldset disabled={!canEdit} className={styles.bare}>
          <VolumesEditor value={volumes} onChange={(next) => form.setFieldValue("volumes", next)} errors={errors} />
        </fieldset>
        <SaveBar dirty={!same(volumes, stored)} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

function HooksSection({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const stored = { pre_deploy: resource.spec.pre_deploy ?? null, post_deploy: resource.spec.post_deploy ?? null }
  const { save, errors, options } = useSpecSave()
  const form = useAppForm({
    defaultValues: stored,
    onSubmit: ({ value }) => save(() => ({ pre_deploy: value.pre_deploy, post_deploy: value.post_deploy })),
  })
  const { pre_deploy: pre, post_deploy: post } = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  return (
    <Section id="hooks" title="Commands" description="If a command fails, the deploy stops and the running version keeps serving." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <fieldset disabled={!canEdit} className={`${styles.form} ${styles.bare}`}>
          <HookEditor label="Before a deploy" description="Runs once before the new version starts serving, for example to migrate a database." value={pre} onChange={(next) => form.setFieldValue("pre_deploy", next)} errors={errors} path="pre_deploy" />
          <HookEditor label="After a deploy" description="Runs once after the new copies are healthy." placeholder={'sh -c "./notify-release"'} value={post} onChange={(next) => form.setFieldValue("post_deploy", next)} errors={errors} path="post_deploy" />
        </fieldset>
        <SaveBar dirty={!same(pre, stored.pre_deploy) || !same(post, stored.post_deploy)} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

function LimitsOnly({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const stored = limitsOf(resource.spec)
  const { save, errors, options } = useSpecSave()
  const form = useAppForm({
    defaultValues: { limits: stored },
    onSubmit: ({ value: { limits } }) => save(() => ({ limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb } })),
  })
  const limits = useSelector(form.store, (state) => state.values.limits)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  return (
    <Section id="limits" title="Limits" description="Ports, storage, health checks and copies come from the compose file." layout="aside" level={3}>
      <form className={styles.form} onSubmit={saveForm(form, options)}>
        <fieldset disabled={!canEdit} className={styles.bare}>
          <LimitsEditor value={limits} onChange={(next) => form.setFieldValue("limits", next)} errors={errors} showReplicas={false} showRestart={false} />
        </fieldset>
        <SaveBar dirty={!same(limits, stored)} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()} />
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
  const { save, errors: saveErrors, options } = useSpecSave()
  const form = useAppForm({
    defaultValues: { files: initial },
    onSubmit: ({ value: { files } }) =>
      save(
        () => ({ files: files.map(({ path, secret, mode, uid, gid }) => ({ path, secret, mode, uid, gid })) }),
        () => ({ files: files.filter((file) => file.path && !(file.secret && file.stored && file.content === "")).map((file) => ({ path: file.path, content: file.content })) }),
      ),
  })
  const files = useSelector(form.store, (state) => state.values.files)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const [localErrors, setLocalErrors] = useState<FieldErrors>({})
  const errors = { ...saveErrors, ...localErrors }
  const secrets = resource.files.filter((file) => file.secret)
  const dirty = JSON.stringify(files) !== JSON.stringify(initial)
  return (
    <Section id="files" title="Files in the app" description="Config files placed in the app’s folders. Secret files stay hidden until you reveal them." layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          const unsealed = unsealedWithoutContent(files)
          setLocalErrors(unsealed)
          if (Object.keys(unsealed).length > 0) return
          void saveForm(form, options)(event)
        }}
      >
        <fieldset className={styles.bare} disabled={!canEdit}>
          <FilesEditor value={files} onChange={(next) => form.setFieldValue("files", next)} errors={errors} />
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
        <SaveBar dirty={dirty} pending={pending} canEdit={canEdit} onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}

const kindNoun: Record<string, string> = { app: "app", service: "background service", database: "database", volume: "storage", cron: "scheduled job" }

function DangerZone() {
  const { resource } = useResource()
  const navigate = useNavigate()
  const noun = kindNoun[resource.kind] ?? "resource"
  return (
    <Section id="delete-resource" title={`Delete this ${noun}`} description="You can restore it from the project page until it’s removed for good." layout="aside" level={3}>
      <div>
        <DestructiveConfirm
          resourceName={resource.slug}
          resourceKind={noun}
          actionLabel={`Delete ${noun}`}
          description="You can restore it from the project page during the recovery period. After that it is removed for good. What happens now:"
          consequences={[
            "It stops running and stops serving traffic right away.",
            "Ports it opened on the server stay reserved until it is removed for good.",
            "Storage is kept until then, so restoring brings the data back.",
            "Variables in other apps that point to it stop working.",
          ]}
          onConfirm={async () => {
            await api.delete(`/resources/${resource.id}`, { confirm: resource.slug })
            notify.success(`Deleted ${resource.name}`, {
              action: {
                label: "Undo",
                onAction: async () => {
                  if (await restoreResource(resource)) navigate(resourceLink(resource.id))
                },
              },
            })
            await invalidate(`/environments/${resource.environment_id}/resources`)
            navigate({ to: "/projects/$projectId", params: { projectId: resource.project_id }, replace: true })
          }}
        />
      </div>
    </Section>
  )
}
