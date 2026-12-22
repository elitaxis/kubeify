"use client"

import type { Route } from "next"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { useEffect, useMemo, useState, useSyncExternalStore } from "react"
import { Button, buttonClass } from "@/components/ui/button"
import { Disclosure } from "@/components/ui/disclosure"
import { CheckboxField, FormField, RadioField, Segmented, SelectInput, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Builder, Catalogue, CreateResourceRequest, DatabaseView, Engine, HealthCheck, PortConfig, ProjectDetail, Resource, ResourceSpec, Server, VolumeMount } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { slugify } from "@/lib/format"
import { useLocationParams } from "@/lib/location"
import { usePermissions } from "@/lib/workspace"
import { PREFILL_KEY } from "@/features/create/model"
import { resourceHref } from "./model"
import { resourceTrail } from "./resource-screen"
import { emptySource, SourceEditor, sourceFromDraft, type SourceDraft } from "./source-fields"
import { errorAt, FilesEditor, HealthEditor, HookEditor, LimitsEditor, pathErrors, PortsEditor, VolumesEditor, type FieldErrors, type FileDraft, type RuntimeLimits } from "./spec-fields"
import styles from "./resources.module.css"

type Kind = "app" | "service" | "database" | "volume"

// The add panel's "More options" hands over what was entered in this tab's session storage, under a key of its
// own (`?prefill=<id>`). A reload of this form keeps it; leaving the form inside the app drops it.
const stashKey = (query: URLSearchParams) => {
  const id = query.get("prefill")
  return id && /^[\w-]+$/.test(id) ? `${PREFILL_KEY}:${id}` : null
}

const noSubscribe = () => () => {}
const pendingDrops = new Map<string, number>()

function readRaw(key: string | null): string | null {
  if (!key) return null
  try {
    return sessionStorage.getItem(key)
  } catch {
    return null
  }
}

function readPrefill(query: URLSearchParams) {
  const get = (name: string) => query.get(name) ?? ""
  const builders: readonly string[] = ["auto", "dockerfile", "railpack"]
  const build = {
    dockerfile: get("dockerfile") || "Dockerfile",
    context: get("context") || ".",
    builder: (builders.includes(get("builder")) ? get("builder") : "auto") as Builder,
    buildCommand: get("build_command"),
    startCommand: get("start_command"),
  }
  const github = { installationId: get("installation"), repository: get("repository"), ref: get("ref") || "main", autoDeploy: get("auto_deploy") !== "false" }
  let source: SourceDraft = emptySource
  switch (get("source")) {
    case "image":
      source = { ...emptySource, type: "image", image: get("image") }
      break
    case "dockerfile":
      source = { ...emptySource, ...build, type: "dockerfile", url: get("url"), ref: get("ref") || "main" }
      break
    case "github":
      source = { ...emptySource, ...build, type: "github", githubBuild: "dockerfile", github }
      break
    case "github-compose":
      source = { ...emptySource, type: "github", githubBuild: "compose", github, composePath: get("path") }
      break
    case "compose":
      source = { ...emptySource, type: "compose", composeFrom: "inline", composeInline: get("inline") }
      break
    case "compose-repository":
      source = { ...emptySource, type: "compose", composeFrom: "repository", url: get("url"), ref: get("ref") || "main", composePath: get("path") }
      break
  }
  const port = Number(get("port"))
  return {
    name: get("name"),
    source,
    ports: Number.isInteger(port) && port > 0 && port < 65536 ? [{ container_port: port }] : [],
    engine: (get("engine") || null) as Engine | null,
    server: get("server") || "auto",
    registry: { use: Boolean(get("registry_user")), server: get("registry_server"), username: get("registry_user"), password: "" },
    version: get("version") || null,
  }
}

const kindHelp: Record<Kind, string> = {
  app: "A website, API or other program that people or apps connect to.",
  service: "A program that keeps running in the background, like a worker that processes jobs.",
  database: "A ready-made database (PostgreSQL, MySQL, MariaDB, MongoDB, Redis or Valkey) that apps can connect to.",
  volume: "Disk space that apps in this environment can share.",
}

export function NewResourceScreen({ projectId }: { projectId: string }) {
  const { ready } = useLocationParams()
  // The router's own query: right after a client-side navigation (the add panel's More options) it's already
  // the new page's, while window.location may still be the previous one.
  const search = useSearchParams()
  // The handoff, read as an external store (the same answer however often React asks), merged over the query.
  const key = stashKey(new URLSearchParams(search.toString()))
  const raw = useSyncExternalStore(noSubscribe, () => readRaw(key), () => null)
  const query = useMemo(() => {
    const merged = new URLSearchParams(search.toString())
    try {
      const stash = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      for (const [name, value] of Object.entries(stash)) if (typeof value === "string" && value) merged.set(name, value)
    } catch {
      // Unreadable: the form starts from the URL alone.
    }
    return merged
  }, [search, raw])
  useEffect(() => {
    if (!key) return
    // A remount right after an unmount (React's development double mount) keeps the handoff.
    window.clearTimeout(pendingDrops.get(key))
    pendingDrops.delete(key)
    return () => {
      // Left inside the app (Back, the rail, Cancel, created): the handoff is done. A reload never gets here.
      pendingDrops.set(
        key,
        window.setTimeout(() => {
          pendingDrops.delete(key)
          try {
            sessionStorage.removeItem(key)
          } catch {
            // Nothing to clear.
          }
        }, 0),
      )
    }
  }, [key])
  const detail = useApi<ProjectDetail>(`/projects/${projectId}`)
  const project = detail.data?.project
  const environments = detail.data?.environments ?? []
  const wanted = query.get("environment")
  const environment = environments.find((env) => env.slug === wanted || env.id === wanted) ?? environments[0]
  const perms = usePermissions({ orgId: project?.org_id, projectId, environmentId: environment?.id })
  const initialKind = (query.get("kind") as Kind | null) ?? "app"

  if (!project || !ready) {
    return (
      <>
        <PageHeader title="New resource" trail={[{ label: "Projects", href: "/projects" as Route }]} />
        {detail.error ? <LoadError error={detail.error} onRetry={() => detail.reload()} what="the project" /> : <SkeletonLines lines={6} label="Loading…" />}
      </>
    )
  }
  if (!environment) {
    return (
      <>
        <PageHeader title="New resource" trail={resourceTrail(project, undefined)} />
        <Notice title="This project has no environments yet." action={<Link href={`/projects/${projectId}` as Route} className="link">Add one</Link>} />
      </>
    )
  }
  if (!perms.loading && !perms.can("resource:create")) {
    return (
      <>
        <PageHeader title="New resource" trail={resourceTrail(project, environment)} />
        <Notice title={`You can’t add resources to ${environment.name}.`}>Ask an admin for a role that can add resources.</Notice>
      </>
    )
  }
  return (
    <NewResourceForm
      key={`${environment.id}-${initialKind}`}
      projectId={projectId}
      detail={detail.data!}
      environmentId={environment.id}
      initialKind={initialKind}
      canDeploy={perms.can("deploy:create")}
      prefill={query}
    />
  )
}

function NewResourceForm({
  projectId,
  detail,
  environmentId,
  initialKind,
  canDeploy,
  prefill,
}: {
  projectId: string
  detail: ProjectDetail
  environmentId: string
  initialKind: Kind
  // Databases are created with their first deploy only for people who can deploy.
  canDeploy: boolean
  prefill: URLSearchParams
}) {
  const [initial] = useState(() => readPrefill(prefill))
  const router = useRouter()
  const environment = detail.environments.find((env) => env.id === environmentId)!
  const servers = useApi<Server[]>("/servers")
  const catalogue = useApi<Catalogue>("/databases/catalogue")
  const [kind, setKind] = useState<Kind>(initialKind)
  const [name, setName] = useState(initial.name)
  const [slug, setSlug] = useState("")
  const [source, setSource] = useState<SourceDraft>(initial.source)
  const [registry, setRegistry] = useState(initial.registry)
  const [serverId, setServerId] = useState<string>(initial.server)
  const [ports, setPorts] = useState<PortConfig[]>(initial.ports)
  const [health, setHealth] = useState<HealthCheck | null>(null)
  const [limits, setLimits] = useState<RuntimeLimits>({ replicas: 1, cpu_millicores: null, memory_mb: null, restart: "unless_stopped" })
  const [volumes, setVolumes] = useState<VolumeMount[]>([])
  const [files, setFiles] = useState<FileDraft[]>([])
  const [preDeploy, setPreDeploy] = useState<ResourceSpec["pre_deploy"]>(null)
  const [postDeploy, setPostDeploy] = useState<ResourceSpec["post_deploy"]>(null)
  const [engine, setEngine] = useState<Engine | null>(initial.engine)
  const [version, setVersion] = useState<string | null>(initial.version)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [failure, setFailure] = useState<string | null>(null)
  const [pending, setPending] = useState(false)

  const compose = kind !== "database" && kind !== "volume" && (source.type === "compose" || (source.type === "github" && source.githubBuild === "compose"))
  const onlineServers = (servers.data ?? []).filter((server) => !server.removed_at)
  const engines = catalogue.data?.engines ?? []
  const chosenEngine = engines.find((item) => item.engine === engine) ?? engines[0]
  const versions = chosenEngine?.versions ?? []
  const chosenVersion = version ?? versions.find((item) => item.default)?.version ?? versions[0]?.version ?? null
  const placement = serverId === "auto" ? {} : { server_id: serverId }
  // A disclosure opens by itself when something in it is wrong.
  const hasError = (...fields: string[]) => fields.some((field) => Object.keys(errors).some((path) => path.startsWith(field) || path.startsWith(`spec/${field}`)))
  const label = kind === "app" ? "app" : kind === "service" ? "background service" : kind === "database" ? "database" : "storage"

  const serverOptions = useMemo(
    () => [
      { value: "auto", label: "Automatic (most free memory)" },
      ...onlineServers.map((server) => ({ value: server.id, label: `${server.name}${server.status === "online" ? "" : ` (${server.status})`}` })),
    ],
    [onlineServers],
  )

  const submit = async () => {
    setErrors({})
    setFailure(null)
    setPending(true)
    try {
      let created: { id: string }
      // Created, but a deploy control refused its first deploy (the database still exists).
      let deployRefused: string | null = null
      if (kind === "database") {
        const database = await api.post<DatabaseView>(`/environments/${environmentId}/databases`, {
          engine: chosenEngine?.engine,
          version: chosenVersion,
          name: name.trim(),
          slug: slug.trim() || null,
          placement,
          limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb },
          // Creating with a deploy needs deploy:create as well.
          deploy: canDeploy,
        })
        created = database
        deployRefused = database.deploy_refused?.message ?? null
      } else {
        const spec: ResourceSpec =
          kind === "volume"
            ? {}
            : {
                source: sourceFromDraft(source),
                ...(compose
                  ? {}
                  : {
                      ports,
                      health_check: health,
                      replicas: limits.replicas,
                      restart: limits.restart,
                      volumes,
                      files: files.map(({ path, secret }) => ({ path, secret })),
                      pre_deploy: preDeploy,
                      post_deploy: postDeploy,
                    }),
                limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb },
              }
        const body: CreateResourceRequest = {
          kind,
          name: name.trim(),
          slug: slug.trim() || null,
          placement,
          spec,
          files: compose ? [] : files.filter((file) => file.path).map((file) => ({ path: file.path, content: file.content })),
          registry: registry.use && source.type === "image" ? { username: registry.username, password: registry.password, server: registry.server.trim() || null } : null,
        }
        created = await api.post<Resource>(`/environments/${environmentId}/resources`, body)
      }
      if (deployRefused) {
        notify.warning(`Created ${name.trim()}, not deployed`, { description: deployRefused })
      } else {
        notify.success(
          `Created ${name.trim()}`,
          kind === "database" ? { description: canDeploy ? "Its first deploy has started." : "Someone who can deploy starts its first deploy." } : undefined,
        )
      }
      await invalidate(`/environments/${environmentId}/resources`)
      const needsAccess = kind !== "database" && kind !== "volume" && (source.type === "dockerfile" || (source.type === "compose" && source.composeFrom === "repository"))
      router.push(needsAccess ? (`${resourceHref(created.id, "settings")}#repository` as Route) : resourceHref(created.id))
    } catch (caught) {
      const byPath = pathErrors(caught)
      setErrors(byPath)
      setFailure(Object.keys(byPath).length ? "Check the fields marked in red and try again." : errorMessage(caught))
    } finally {
      setPending(false)
    }
  }

  return (
    <>
      <PageHeader title="New resource" trail={resourceTrail(detail.project, environment)} meta={<span>in {environment.name}</span>} />
      <form
        className={styles.newForm}
        noValidate
        onSubmit={(event) => {
          event.preventDefault()
          void submit()
        }}
      >
        <Section id="kind" title="What to create" description={kindHelp[kind]} layout="aside">
          <div className={styles.form}>
            <Segmented
              aria-label="Kind"
              value={kind}
              onValueChange={(next) => setKind(next as Kind)}
              options={[
                { value: "app", label: "App" },
                { value: "database", label: "Database" },
                { value: "service", label: "Background service" },
                { value: "volume", label: "Storage" },
              ]}
            />
            <div className={styles.formPair}>
              <FormField label="Name" error={errorAt(errors, "name")}>
                <TextInput name="resource-name" required value={name} onValueChange={(next: string) => setName(next)} autoFocus placeholder={kind === "database" ? "postgres" : "api"} />
              </FormField>
              <FormField label="Short name" description={kind === "volume" ? "Apps that use this storage refer to it by this name." : "Other apps connect to it by this name."} error={errorAt(errors, "slug")}>
                <TextInput name="resource-slug" mono value={slug} onValueChange={(next: string) => setSlug(next)} placeholder={slugify(name) || "api"} spellCheck={false} autoCapitalize="off" />
              </FormField>
            </div>
          </div>
        </Section>

        {kind === "database" ? (
          <Section id="engine" title="Database" layout="aside">
            {catalogue.error ? (
              <LoadError error={catalogue.error} onRetry={() => catalogue.reload()} what="the database catalogue" />
            ) : !catalogue.data ? (
              <SkeletonLines lines={3} label="Loading engines…" />
            ) : (
              <div className={styles.form}>
                <RadioField
                  label="Type"
                  name="engine"
                  value={chosenEngine?.engine ?? null}
                  onValueChange={(next) => {
                    setEngine(next as Engine)
                    setVersion(null)
                  }}
                  options={engines.map((item) => ({ value: item.engine, label: item.label, description: `Port ${item.port}` }))}
                />
                <FormField label="Version" width="sm" error={errorAt(errors, "version")}>
                  <SelectInput options={versions.map((item) => ({ value: item.version, label: item.default ? `${item.version} (default)` : item.version }))} value={chosenVersion} onValueChange={setVersion} />
                </FormField>
              </div>
            )}
          </Section>
        ) : null}

        {kind === "app" || kind === "service" ? (
          <Section id="source" title="What it runs" layout="aside">
            <div className={styles.form}>
              <SourceEditor value={source} onChange={setSource} errors={errors} environmentId={environmentId} />
              {source.type === "image" ? (
                <>
                  <CheckboxField label="Sign in to a private registry" description="For private images. A registry is where app images are stored." checked={registry.use} onCheckedChange={(checked) => setRegistry({ ...registry, use: checked })} />
                  {registry.use ? (
                    <div className={styles.formRow}>
                      <FormField label="Registry" description="Leave empty to use the image’s own registry.">
                        <TextInput mono value={registry.server} onValueChange={(next: string) => setRegistry({ ...registry, server: next })} placeholder="ghcr.io" />
                      </FormField>
                      <FormField label="Username" error={errorAt(errors, "registry/username")}>
                        <TextInput value={registry.username} onValueChange={(next: string) => setRegistry({ ...registry, username: next })} autoComplete="off" />
                      </FormField>
                      <FormField label="Password or token" description="Stored encrypted and never shown again." error={errorAt(errors, "registry/password")}>
                        <TextInput type="password" value={registry.password} onValueChange={(next: string) => setRegistry({ ...registry, password: next })} autoComplete="new-password" />
                      </FormField>
                    </div>
                  ) : null}
                </>
              ) : null}
            </div>
          </Section>
        ) : null}

        <Section id="placement" title="Where it runs" layout="aside" hideTitle>
          <div className={styles.form}>
            <FormField label="Server" width="md" description="All copies run on the same server." error={errorAt(errors, "placement/server_id")}>
              <SelectInput options={serverOptions} value={serverId} onValueChange={(next) => setServerId(next ?? "auto")} />
            </FormField>
            {onlineServers.length === 0 && servers.data ? <p className={styles.warning}>No servers yet. Add one under Servers before creating anything.</p> : null}
          </div>
        </Section>

        {kind !== "volume" ? (
          <Section id="more" title="More options" description="You can also change all of these later in Settings." layout="aside">
            <div className={styles.folds}>
              {(kind === "app" || kind === "service") && !compose ? (
                <Disclosure
                  title="Ports and health check"
                  summary={ports.length ? `${ports.length === 1 ? "1 port" : `${ports.length} ports`}${health ? ", health check on" : ""}` : undefined}
                  defaultOpen={ports.length > 0 || hasError("ports", "health_check")}
                  key={hasError("ports", "health_check") ? "wrong-traffic" : "traffic"}
                >
                  <div className={styles.form}>
                    <PortsEditor value={ports} onChange={setPorts} errors={errors} />
                    <HealthEditor value={health} onChange={setHealth} errors={errors} defaultPort={ports[0]?.container_port} />
                  </div>
                </Disclosure>
              ) : null}
              <Disclosure title={compose || kind === "database" ? "CPU and memory limits" : "Copies and limits"} defaultOpen={hasError("replicas", "limits")} key={hasError("replicas", "limits") ? "wrong-limits" : "limits"}>
                <LimitsEditor value={limits} onChange={setLimits} errors={errors} showReplicas={!compose && kind !== "database"} showRestart={!compose && kind !== "database"} />
              </Disclosure>
              {(kind === "app" || kind === "service") && !compose ? (
                <>
                  <Disclosure
                    title="Storage and files"
                    summary={volumes.length + files.length ? `${volumes.length} storage, ${files.length} files` : undefined}
                    defaultOpen={volumes.length + files.length > 0 || hasError("volumes", "files")}
                    key={hasError("volumes", "files") ? "wrong-storage" : "storage"}
                  >
                    <div className={styles.form}>
                      <VolumesEditor value={volumes} onChange={setVolumes} errors={errors} />
                      <FilesEditor value={files} onChange={setFiles} errors={errors} />
                    </div>
                  </Disclosure>
                  <Disclosure title="Commands before and after a deploy" summary={preDeploy || postDeploy ? "Set" : undefined} defaultOpen={Boolean(preDeploy || postDeploy) || hasError("pre_deploy", "post_deploy")} key={hasError("pre_deploy", "post_deploy") ? "wrong-hooks" : "hooks"}>
                    <div className={styles.form}>
                      <HookEditor label="Before a deploy" description="Runs once before the new version starts serving, for example to migrate a database." value={preDeploy ?? null} onChange={setPreDeploy} errors={errors} path="pre_deploy" />
                      <HookEditor label="After a deploy" description="Runs once after the new copies are healthy." placeholder={'sh -c "./notify-release"'} value={postDeploy ?? null} onChange={setPostDeploy} errors={errors} path="post_deploy" />
                    </div>
                  </Disclosure>
                </>
              ) : null}
            </div>
          </Section>
        ) : null}

        <div className={styles.submitBar} data-toast-clear="">
          <Button type="submit" variant="primary" disabled={!name.trim()} pending={pending}>
            Create {label}
          </Button>
          <Link href={`/projects/${projectId}?environment=${encodeURIComponent(environment.slug)}` as Route} className={buttonClass({ variant: "ghost" })}>
            Cancel
          </Link>
          {failure ? (
            <p className={styles.danger} role="alert">
              {failure}
            </p>
          ) : (
            <p className={styles.note}>{!name.trim() ? "Give it a name." : kind === "database" ? "It starts right away." : kind === "volume" ? "" : "Nothing runs until you deploy it."}</p>
          )}
        </div>
      </form>
    </>
  )
}
