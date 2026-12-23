"use client"

import type { Route } from "next"
import { useRouter } from "next/navigation"
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react"
import { KeepDraft } from "@/components/ui/keep-draft"
import { Button } from "@/components/ui/button"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { FormField, NumberField, SelectInput, TextInput } from "@/components/ui/forms"
import { SaveBar } from "@/components/ui/save-bar"
import { Section } from "@/components/ui/section"
import { SecretValue } from "@/components/ui/secret-value"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { BuildSettings, Resource, ResourceSpec } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { isBuildServer } from "@/features/servers/model"
import { CliBuildTokenDialog } from "./cli-build"
import { CronJobs } from "./cron-jobs"
import { ResourceBackupsSettings } from "@/features/backups/resource-section"
import { canBackUp } from "@/features/backups/schedules"
import { BuildCacheSection } from "@/features/builds/cache-panel"
import { FileBrowser } from "./file-browser"
import { UpdatesSection, watchesImages } from "./image-updates"
import { BuildPlanSummary } from "./build-plan"
import { AdvancedSections, AutoscalingSection, ClaimFiles, ClusterPlacement, RolloutSection, SchedulingSection, StorageSection, useKubernetes } from "./kubernetes"
import { repositoryOf, resourceHref } from "./model"
import { RepositoryAccess } from "./repository-access"
import { useResource } from "./resource-screen"
import { updateResource, type ResourceChange } from "./update-resource"
import { restoreResource } from "./restore"
import { draftFromSource, SourceEditor, sourceFromDraft, type SourceDraft } from "./source-fields"
import { errorAt, FilesEditor, HealthEditor, HookEditor, LimitsEditor, pathErrors, PortsEditor, unsealedWithoutContent, VolumesEditor, type FieldErrors, type FileDraft, type RuntimeLimits } from "./spec-fields"
import styles from "./resources.module.css"


// Saves one section of the spec; the rest stays as it is stored (updateResource).
function useSpecSave() {
  const { resource, reload } = useResource()
  const [errors, setErrors] = useState<FieldErrors>({})
  const [pending, setPending] = useState(false)
  const save = async (event: FormEvent<HTMLFormElement>, patch: (stored: ResourceSpec) => Partial<ResourceSpec>, extra: (stored: Resource) => Pick<ResourceChange, "files" | "placement"> = () => ({})) => {
    const attempt = startSave(event)
    setErrors({})
    setPending(true)
    try {
      await updateResource(resource.id, (stored) => ({ spec: { ...stored.spec, ...patch(stored.spec) }, ...extra(stored) }))
      attempt.saved(resource.current_deployment_id ? "It applies with the next deploy." : undefined)
      await Promise.all([reload(), invalidate(`/resources/${resource.id}/deploy/preview`)])
      return true
    } catch (caught) {
      const byPath = pathErrors(caught)
      setErrors(byPath)
      attempt.failed(errorMessage(caught), byPath)
      return false
    } finally {
      setPending(false)
    }
  }
  return { save, errors, pending }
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
  const [name, setName] = useState(resource.name)
  const [slug, setSlug] = useState(resource.slug)
  const [description, setDescription] = useState(resource.description)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [pending, setPending] = useState(false)
  const dirty = name !== resource.name || slug !== resource.slug || description !== resource.description
  return (
    <Section id="general" title="Name and description" layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          const attempt = startSave(event)
          setPending(true)
          setErrors({})
          try {
            await updateResource(resource.id, () => ({ name: name.trim(), slug: slug.trim(), description: description.trim() }))
            attempt.saved()
            await reload()
          } catch (caught) {
            const byPath = pathErrors(caught)
            setErrors(byPath)
            attempt.failed(errorMessage(caught), byPath)
          } finally {
            setPending(false)
          }
        }}
      >
        <div className={styles.formPair}>
          <FormField label="Name" error={errorAt(errors, "name")} disabled={!canEdit}>
            <TextInput value={name} onValueChange={(next: string) => setName(next)} disabled={!canEdit} required />
          </FormField>
          <FormField
            label="Short name"
            description={resource.kind === "volume" ? "Apps that use this storage refer to it by this name. If you change it, update those apps." : "Other apps connect to it by this name. If you change it, update the apps that use it."}
            error={errorAt(errors, "slug")}
            disabled={!canEdit}
          >
            <TextInput mono value={slug} onValueChange={(next: string) => setSlug(next)} disabled={!canEdit} spellCheck={false} autoCapitalize="off" />
          </FormField>
        </div>
        <FormField label="Description" disabled={!canEdit}>
          <TextInput value={description} onValueChange={(next: string) => setDescription(next)} disabled={!canEdit} />
        </FormField>
        <SaveBar
          dirty={dirty}
          pending={pending}
          canEdit={canEdit}
          onDiscard={() => {
            setName(resource.name)
            setSlug(resource.slug)
            setDescription(resource.description)
            setErrors({})
          }}
        />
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
    <Section id="source" title="Source" layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void save(event, () => ({ source: sourceFromDraft(draft) }))
        }}
      >
        <fieldset className={`${styles.form} ${styles.bare}`} disabled={!canEdit}>
          <SourceEditor value={draft} onChange={setDraft} errors={errors} environmentId={resource.environment_id} />
        </fieldset>
        <SaveBar dirty={dirty} pending={pending} canEdit={canEdit} onDiscard={() => setDraft(initial)} />
      </form>
    </Section>
  )
}

function BuildSection({ canEdit }: { canEdit: boolean }) {
  const { resource, servers } = useResource()
  const build: BuildSettings = resource.spec.build ?? {}
  const [serverId, setServerId] = useState(build.server_id ?? "auto")
  const [timeout, setTimeoutSeconds] = useState<number | null>(build.timeout_seconds ?? 1800)
  const [platforms, setPlatforms] = useState((build.platforms ?? []).join(", "))
  const [cliToken, setCliToken] = useState(false)
  // `kubeify build` builds Dockerfile and Git sources (n88).
  const cliBuilds = resource.spec.source?.type === "dockerfile" || resource.spec.source?.type === "git"
  const { save, errors, pending } = useSpecSave()
  const next: BuildSettings = {
    server_id: serverId === "auto" ? null : serverId,
    timeout_seconds: timeout ?? 1800,
    platforms: platforms
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean),
  }
  const dirty = JSON.stringify(next) !== JSON.stringify({ server_id: build.server_id ?? null, timeout_seconds: build.timeout_seconds ?? 1800, platforms: build.platforms ?? [] })
  // Dedicated build servers first; a chosen server that went offline stays
  // listed so the form still shows it.
  const choices = servers
    .filter((server) => !server.removed_at && (server.status === "online" || server.id === build.server_id))
    .sort((a, b) => Number(isBuildServer(b)) - Number(isBuildServer(a)))
  return (
    <Section id="build" title="Build" layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          // allow_app_server no longer does anything; keep what's stored.
          // Fields this form doesn't edit (the cache size and location, n87) are kept.
          void save(event, ({ build: stored }) => ({ build: { ...stored, ...next, cache_mb: stored?.cache_mb ?? 4096, allow_app_server: stored?.allow_app_server ?? false } }))
        }}
      >
        <div className={styles.formPair}>
          <FormField label="Build server" description="Automatic uses a dedicated build server when there is one." error={errorAt(errors, "build/server_id")} disabled={!canEdit}>
            <SelectInput
              options={[
                { value: "auto", label: "Automatic" },
                ...choices.map((server) => ({ value: server.id, label: isBuildServer(server) ? `${server.name} (build server)` : server.name })),
              ]}
              value={serverId}
              onValueChange={(value) => setServerId(value ?? "auto")}
              disabled={!canEdit}
            />
          </FormField>
          <FormField label="Time limit" error={errorAt(errors, "build/timeout_seconds")} disabled={!canEdit}>
            <NumberField unit="seconds" value={timeout} onValueChange={(value: number | null) => setTimeoutSeconds(value)} min={60} max={14400} step={60} format={{ useGrouping: false }} disabled={!canEdit} />
          </FormField>
        </div>
        <FormField
          label="Platforms"
          description="Leave empty to build for the servers it runs on. Each platform builds on a server of that platform if there is one, otherwise by emulation, which is slower."
          error={errorAt(errors, "build/platforms")}
          disabled={!canEdit}
        >
          <TextInput mono value={platforms} onValueChange={(value: string) => setPlatforms(value)} placeholder="linux/amd64, linux/arm64" disabled={!canEdit} spellCheck={false} />
        </FormField>
        <BuildPlanSummary resourceId={resource.id} updatedAt={resource.updated_at} />
        <SaveBar
          dirty={dirty}
          pending={pending}
          canEdit={canEdit}
          onDiscard={() => {
            setServerId(build.server_id ?? "auto")
            setTimeoutSeconds(build.timeout_seconds ?? 1800)
            setPlatforms((build.platforms ?? []).join(", "))
          }}
        >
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
  const [server, setServer] = useState(resource.registry?.server ?? "")
  const [username, setUsername] = useState(resource.registry?.username ?? "")
  const [password, setPassword] = useState("")
  const [pending, setPending] = useState(false)
  return (
    <Section
      id="registry"
      title="Image registry sign-in"
      description={resource.registry ? `Signed in to ${resource.registry.server} as ${resource.registry.username}.` : "For private images. The password is stored encrypted and never shown."}
      layout="aside"
      level={3}
    >
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          const attempt = startSave(event)
          setPending(true)
          try {
            await api.put(`/resources/${resource.id}/registry-credentials`, { server: server.trim() || null, username: username.trim(), password })
            setPassword("")
            attempt.saved()
            await reload()
          } catch (caught) {
            attempt.failed(errorMessage(caught))
          } finally {
            setPending(false)
          }
        }}
      >
        <div className={styles.formRow}>
          <FormField label="Registry" disabled={!canEdit}>
            <TextInput mono value={server} onValueChange={(value: string) => setServer(value)} placeholder="ghcr.io" disabled={!canEdit} />
          </FormField>
          <FormField label="Username" disabled={!canEdit}>
            <TextInput value={username} onValueChange={(value: string) => setUsername(value)} disabled={!canEdit} />
          </FormField>
          <FormField label={resource.registry ? "New password or token" : "Password or token"} disabled={!canEdit}>
            <TextInput type="password" value={password} onValueChange={(value: string) => setPassword(value)} autoComplete="new-password" disabled={!canEdit} />
          </FormField>
        </div>
        <SaveBar
          dirty={Boolean(username.trim() && password)}
          pending={pending}
          canEdit={canEdit}
          onDiscard={() => {
            setServer(resource.registry?.server ?? "")
            setUsername(resource.registry?.username ?? "")
            setPassword("")
          }}
        >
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

function PlacementSection({ canEdit }: { canEdit: boolean }) {
  const { resource, servers } = useResource()
  const [serverId, setServerId] = useState(resource.placement.server_id ?? "auto")
  const { save, errors, pending } = useSpecSave()
  const current = servers.find((server) => server.id === resource.server_id)
  return (
    <Section id="placement" title="Server" description={current ? `Runs on ${current.name}.` : "Not placed on a server yet."} layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void save(event, () => ({}), ({ placement }) => ({ placement: { ...placement, server_id: serverId === "auto" ? null : serverId } }))
        }}
      >
        <FormField
          label="Server"
          description={`Moving it redeploys it on the new server. Data in storage volumes doesn’t move.${servers.some(isBuildServer) ? " Dedicated build servers only run builds." : ""}`}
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
        <SaveBar dirty={serverId !== (resource.placement.server_id ?? "auto")} pending={pending} canEdit={canEdit} onDiscard={() => setServerId(resource.placement.server_id ?? "auto")} />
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
  const spec = resource.spec
  const [limits, setLimits] = useState(limitsOf(spec))
  const limitsSave = useSpecSave()
  return (
    <Section id="limits" title="Copies and limits" description="To change the number of copies right away, use Scale in the page’s menu." layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void limitsSave.save(event, () => ({ replicas: limits.replicas, restart: limits.restart, limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb } }))
        }}
      >
        <fieldset disabled={!canEdit} className={styles.bare}>
          <LimitsEditor value={limits} onChange={setLimits} errors={limitsSave.errors} />
        </fieldset>
        <SaveBar dirty={!same(limits, limitsOf(spec))} pending={limitsSave.pending} canEdit={canEdit} onDiscard={() => setLimits(limitsOf(spec))} />
      </form>
    </Section>
  )
}

// Ports and the health check: what traffic reaches the app and when it counts as ready for it.
function RuntimeTraffic({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const spec = resource.spec
  const [ports, setPorts] = useState(spec.ports ?? [])
  const [health, setHealth] = useState(spec.health_check ?? null)
  const portsSave = useSpecSave()
  const healthSave = useSpecSave()
  return (
    <>
      <Section id="ports" title="Ports" description={resource.ports.length ? `Open to the internet on ${resource.ports.map((port) => port.host_port).join(", ")}.` : undefined} layout="aside" level={3}>
        <form
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault()
            void portsSave.save(event, () => ({ ports }))
          }}
        >
          <fieldset disabled={!canEdit} className={styles.bare}>
            <PortsEditor value={ports} onChange={setPorts} errors={portsSave.errors} allocated={resource.ports} />
          </fieldset>
          <SaveBar dirty={!same(ports, spec.ports ?? [])} pending={portsSave.pending} canEdit={canEdit} onDiscard={() => setPorts(spec.ports ?? [])} />
        </form>
      </Section>
      <Section id="health" title="Health check" description="New copies get traffic only once they are healthy." layout="aside" level={3}>
        <form
          className={styles.form}
          onSubmit={(event) => {
            event.preventDefault()
            void healthSave.save(event, () => ({ health_check: health }))
          }}
        >
          <fieldset disabled={!canEdit} className={styles.bare}>
            <HealthEditor value={health} onChange={setHealth} errors={healthSave.errors} defaultPort={ports[0]?.container_port} />
          </fieldset>
          <SaveBar dirty={!same(health, spec.health_check ?? null)} pending={healthSave.pending} canEdit={canEdit} onDiscard={() => setHealth(spec.health_check ?? null)} />
        </form>
      </Section>
    </>
  )
}

function RuntimeStorage({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const spec = resource.spec
  const [volumes, setVolumes] = useState(spec.volumes ?? [])
  const volumesSave = useSpecSave()
  return (
    <Section id="volumes" title="Storage volumes" description="Kept between deploys." layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void volumesSave.save(event, () => ({ volumes }))
        }}
      >
        <fieldset disabled={!canEdit} className={styles.bare}>
          <VolumesEditor value={volumes} onChange={setVolumes} errors={volumesSave.errors} />
        </fieldset>
        <SaveBar dirty={!same(volumes, spec.volumes ?? [])} pending={volumesSave.pending} canEdit={canEdit} onDiscard={() => setVolumes(spec.volumes ?? [])} />
      </form>
    </Section>
  )
}

function HooksSection({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const spec = resource.spec
  const [pre, setPre] = useState(spec.pre_deploy ?? null)
  const [post, setPost] = useState(spec.post_deploy ?? null)
  const hooksSave = useSpecSave()
  return (
    <Section id="hooks" title="Commands" description="If a command fails, the deploy stops and the running version keeps serving." layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void hooksSave.save(event, () => ({ pre_deploy: pre, post_deploy: post }))
        }}
      >
        <fieldset disabled={!canEdit} className={`${styles.form} ${styles.bare}`}>
          <HookEditor label="Before a deploy" description="Runs once before the new version starts serving, for example to migrate a database." value={pre} onChange={setPre} errors={hooksSave.errors} path="pre_deploy" />
          <HookEditor label="After a deploy" description="Runs once after the new copies are healthy." placeholder={'sh -c "./notify-release"'} value={post} onChange={setPost} errors={hooksSave.errors} path="post_deploy" />
        </fieldset>
        <SaveBar
          dirty={!same(pre, spec.pre_deploy ?? null) || !same(post, spec.post_deploy ?? null)}
          pending={hooksSave.pending}
          canEdit={canEdit}
          onDiscard={() => {
            setPre(spec.pre_deploy ?? null)
            setPost(spec.post_deploy ?? null)
          }}
        />
      </form>
    </Section>
  )
}

function LimitsOnly({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const [limits, setLimits] = useState(limitsOf(resource.spec))
  const { save, errors, pending } = useSpecSave()
  return (
    <Section id="limits" title="Limits" description="Ports, storage, health checks and copies come from the compose file." layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void save(event, () => ({ limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb } }))
        }}
      >
        <fieldset disabled={!canEdit} className={styles.bare}>
          <LimitsEditor value={limits} onChange={setLimits} errors={errors} showReplicas={false} showRestart={false} />
        </fieldset>
        <SaveBar dirty={JSON.stringify(limits) !== JSON.stringify(limitsOf(resource.spec))} pending={pending} canEdit={canEdit} onDiscard={() => setLimits(limitsOf(resource.spec))} />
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
    <Section id="files" title="Files in the app" description="Config files placed in the app’s folders. Secret files stay hidden until you reveal them." layout="aside" level={3}>
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          const unsealed = unsealedWithoutContent(files)
          setLocalErrors(unsealed)
          if (Object.keys(unsealed).length > 0) return
          void save(
            event,
            () => ({ files: files.map(({ path, secret, mode, uid, gid }) => ({ path, secret, mode, uid, gid })) }),
            () => ({ files: files.filter((file) => file.path && !(file.secret && file.stored && file.content === "")).map((file) => ({ path: file.path, content: file.content })) }),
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
        <SaveBar dirty={dirty} pending={pending} canEdit={canEdit} onDiscard={() => setFiles(initial)} />
      </form>
    </Section>
  )
}

const kindNoun: Record<string, string> = { app: "app", service: "background service", database: "database", volume: "storage", cron: "scheduled job" }

function DangerZone() {
  const { resource } = useResource()
  const router = useRouter()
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
                  if (await restoreResource(resource)) router.push(resourceHref(resource.id))
                },
              },
            })
            await invalidate(`/environments/${resource.environment_id}/resources`)
            router.replace(`/projects/${resource.project_id}` as Route)
          }}
        />
      </div>
    </Section>
  )
}
