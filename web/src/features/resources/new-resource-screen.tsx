import { useSelector } from "@tanstack/react-form"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useMemo, useState, useSyncExternalStore } from "react"
import { Link } from "@/components/ui/link"
import { sendForm, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { Disclosure } from "@/components/ui/disclosure"
import { FormField, RadioField, Segmented, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { isBuildServer } from "@/features/servers/model"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Builder, Catalogue, CreateResourceRequest, DatabaseView, Engine, EnvironmentRuntime, HealthCheck, Hook, PortConfig, ProjectDetail, Resource, ResourceSpec, Server, VolumeMount } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { slugify } from "@/lib/format"
import { usePermissions } from "@/lib/workspace"
import { PREFILL_KEY } from "@/features/create/model"
import { linkTo } from "@/lib/links"
import { resourceLink } from "./pages"
import { resourceTrail } from "./resource-screen"
import { imageUpdateChange } from "./image-tag"
import { emptySource, SourceEditor, sourceFromDraft, type SourceDraft } from "./source-fields"
import { errorAt, FilesEditor, HealthEditor, HookEditor, LimitsEditor, pathErrors, PortsEditor, VolumesEditor, type FieldErrors, type FileDraft, type RuntimeLimits } from "./spec-fields"
import styles from "./resources.module.css"
import { stringifySearch } from "@/lib/search"

type Kind = "app" | "service" | "database" | "volume"

// The add panel's "More options" hands over what was entered in this tab's session storage, under a key of its
// own (`?prefill=<id>`). A reload of this form keeps it; leaving the form inside the app drops it.
const stashKey = (id: string | undefined) => {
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
      source = { ...emptySource, type: "image", image: get("image"), imageUpdates: get("image_updates") === "true" }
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
  const search = useSearch({ from: "/_app/projects/$projectId/new" })
  // The handoff, read as an external store (the same answer however often React asks), merged over the query.
  const key = stashKey(search.prefill)
  const raw = useSyncExternalStore(noSubscribe, () => readRaw(key), () => null)
  const query = useMemo(() => {
    const merged = new URLSearchParams(stringifySearch(search))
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

  if (!project) {
    return (
      <>
        <PageHeader title="New resource" trail={[{ label: "Projects", link: linkTo({ to: "/projects" }) }]} />
        {detail.error ? <LoadError error={detail.error} onRetry={() => detail.reload()} what="the project" /> : <SkeletonLines lines={6} label="Loading…" />}
      </>
    )
  }
  if (!environment) {
    return (
      <>
        <PageHeader title="New resource" trail={resourceTrail(project, undefined)} />
        <Notice title="This project has no environments yet." action={<Link to="/projects/$projectId" params={{ projectId }} className="link">Add one</Link>} />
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
      canUpdate={perms.can("resource:update")}
      prefill={query}
    />
  )
}

interface NewResourceDraft {
  kind: Kind
  name: string
  slug: string
  source: SourceDraft
  registry: { use: boolean; server: string; username: string; password: string }
  server_id: string
  ports: PortConfig[]
  health_check: HealthCheck | null
  limits: RuntimeLimits
  volumes: VolumeMount[]
  files: FileDraft[]
  pre_deploy: Hook | null
  post_deploy: Hook | null
  // Null until picked: the catalogue's first engine, and its default version.
  engine: Engine | null
  version: string | null
}

function firstDraft(kind: Kind, prefill: URLSearchParams): NewResourceDraft {
  const { server, ...given } = readPrefill(prefill)
  return {
    kind,
    slug: "",
    ...given,
    server_id: server,
    health_check: null,
    limits: { replicas: 1, cpu_millicores: null, memory_mb: null, restart: "unless_stopped" },
    volumes: [],
    files: [],
    pre_deploy: null,
    post_deploy: null,
  }
}

const isCompose = ({ kind, source }: Pick<NewResourceDraft, "kind" | "source">) =>
  kind !== "database" && kind !== "volume" && (source.type === "compose" || (source.type === "github" && source.githubBuild === "compose"))

// The engine and version picked, or the ones offered first.
function databaseOf(engines: Catalogue["engines"], { engine, version }: Pick<NewResourceDraft, "engine" | "version">) {
  const chosenEngine = engines.find((item) => item.engine === engine) ?? engines[0]
  const versions = chosenEngine?.versions ?? []
  return { chosenEngine, versions, chosenVersion: version ?? versions.find((item) => item.default)?.version ?? versions[0]?.version ?? null }
}

function NewResourceForm({
  projectId,
  detail,
  environmentId,
  initialKind,
  canDeploy,
  canUpdate,
  prefill,
}: {
  projectId: string
  detail: ProjectDetail
  environmentId: string
  initialKind: Kind
  // Databases are created with their first deploy only for people who can deploy.
  canDeploy: boolean
  canUpdate: boolean
  prefill: URLSearchParams
}) {
  const canWatch = canDeploy && canUpdate
  const navigate = useNavigate()
  const environment = detail.environments.find((env) => env.id === environmentId)!
  const servers = useApi<Server[]>("/servers")
  const catalogue = useApi<Catalogue>("/databases/catalogue")
  const engines = catalogue.data?.engines ?? []
  const [defaultValues] = useState(() => firstDraft(initialKind, prefill))
  const [errors, setErrors] = useState<FieldErrors>({})
  const [failure, setFailure] = useState<string | null>(null)
  // What is wrong comes by path (spec/ports/0/container_port), so it is kept beside the form.
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      const { kind, name, slug, source, registry, limits, files } = value
      const compose = isCompose(value)
      const placement = value.server_id === "auto" ? {} : { server_id: value.server_id }
      let created: { id: string }
      // Created, but a deploy control refused its first deploy (the database still exists).
      let deployRefused: string | null = null
      if (kind === "database") {
        const { chosenEngine, chosenVersion } = databaseOf(engines, value)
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
                      ports: value.ports,
                      health_check: value.health_check,
                      replicas: limits.replicas,
                      restart: limits.restart,
                      volumes: value.volumes,
                      files: files.map(({ path, secret }) => ({ path, secret })),
                      pre_deploy: value.pre_deploy,
                      post_deploy: value.post_deploy,
                    }),
                limits: { cpu_millicores: limits.cpu_millicores, memory_mb: limits.memory_mb },
              }
        const body: CreateResourceRequest = {
          kind,
          name: name.trim(),
          slug: slug.trim() || null,
          placement,
          spec,
          image_updates: canWatch && spec.source?.type === "image" ? imageUpdateChange(source.image, source.imageUpdates) : undefined,
          files: compose ? [] : files.filter((file) => file.path).map((file) => ({ path: file.path, content: file.content })),
          registry: registry.use && source.type === "image" ? { username: registry.username, password: registry.password, server: registry.server.trim() || null } : null,
        }
        created = await api.post<Resource>(`/environments/${environmentId}/resources`, body)
      }
      if (deployRefused) {
        notify.warning(`Created ${name.trim()}, not deployed`, { description: deployRefused })
      } else {
        announce(`Created ${name.trim()}`)
      }
      await invalidate(`/environments/${environmentId}/resources`)
      const needsAccess = kind !== "database" && kind !== "volume" && (source.type === "dockerfile" || (source.type === "compose" && source.composeFrom === "repository"))
      navigate(needsAccess ? resourceLink(created.id, "settings", "repository") : resourceLink(created.id))
    },
  })
  const draft = useSelector(form.store, (state) => state.values)
  const { kind, name, source, registry, ports, health_check: health, limits, volumes, files, pre_deploy: preDeploy, post_deploy: postDeploy } = draft
  const pending = useSelector(form.store, (state) => state.isSubmitting)

  const compose = isCompose(draft)
  const appServers = (servers.data ?? []).filter((server) => !server.removed_at && !isBuildServer(server))
  const runtime = useApi<EnvironmentRuntime>(servers.data && !appServers.length ? `/environments/${environmentId}/runtime` : null)
  const { chosenEngine, versions, chosenVersion } = databaseOf(engines, draft)
  // A disclosure opens by itself when something in it is wrong.
  const hasError = (...fields: string[]) => fields.some((field) => Object.keys(errors).some((path) => path.startsWith(field) || path.startsWith(`spec/${field}`)))
  const label = kind === "app" ? "app" : kind === "service" ? "background service" : kind === "database" ? "database" : "storage"

  const serverOptions = useMemo(
    () => [
      { value: "auto", label: "Automatic (most free memory)" },
      ...appServers.map((server) => ({ value: server.id, label: `${server.name}${server.status === "online" ? "" : ` (${server.status})`}` })),
    ],
    [appServers],
  )

  const submit = async () => {
    setErrors({})
    setFailure(null)
    try {
      await sendForm(form)
    } catch (caught) {
      const byPath = pathErrors(caught)
      setErrors(byPath)
      setFailure(Object.keys(byPath).length ? "Check the fields marked in red and try again." : errorMessage(caught))
    }
  }

  return (
    <>
      <PageHeader title="New resource" trail={resourceTrail(detail.project, environment)} meta={<span>in {environment.name}</span>} />
      <form
        className={styles.panel}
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
              onValueChange={(next) => form.setFieldValue("kind", next as Kind)}
              options={[
                { value: "app", label: "App" },
                { value: "database", label: "Database" },
                { value: "service", label: "Background service" },
                { value: "volume", label: "Storage" },
              ]}
            />
            <div className={styles.formRow}>
              <form.AppField name="name">
                {(field) => <field.Text label="Name" error={errorAt(errors, "name")} name="resource-name" required autoFocus placeholder={kind === "database" ? "postgres" : "api"} />}
              </form.AppField>
              <form.AppField name="slug">
                {(field) => (
                  <field.Text
                    label="Short name"
                    description={kind === "volume" ? "Apps that use this storage refer to it by this name." : "Other apps connect to it by this name."}
                    error={errorAt(errors, "slug")}
                    name="resource-slug"
                    mono
                    placeholder={slugify(name) || "api"}
                    spellCheck={false}
                    autoCapitalize="off"
                  />
                )}
              </form.AppField>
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
                    form.setFieldValue("engine", next as Engine)
                    form.setFieldValue("version", null)
                  }}
                  options={engines.map((item) => ({ value: item.engine, label: item.label, description: `Port ${item.port}` }))}
                />
                <FormField label="Version" error={errorAt(errors, "version")}>
                  <SelectInput options={versions.map((item) => ({ value: item.version, label: item.default ? `${item.version} (default)` : item.version }))} value={chosenVersion} onValueChange={(next) => form.setFieldValue("version", next)} />
                </FormField>
              </div>
            )}
          </Section>
        ) : null}

        {kind === "app" || kind === "service" ? (
          <Section id="source" title="What it runs" layout="aside">
            <div className={styles.form}>
              <SourceEditor canWatch={canWatch} value={source} onChange={(next) => form.setFieldValue("source", next)} errors={errors} environmentId={environmentId} />
              {source.type === "image" ? (
                <>
                  <form.AppField name="registry.use">
                    {(field) => <field.Checkbox label="Sign in to a private registry" description="For private images. A registry is where app images are stored." />}
                  </form.AppField>
                  {registry.use ? (
                    <div className={styles.formRow}>
                      <form.AppField name="registry.server">
                        {(field) => <field.Text label="Registry" description="Leave empty to use the image’s own registry." mono placeholder="ghcr.io" />}
                      </form.AppField>
                      <form.AppField name="registry.username">
                        {(field) => <field.Text label="Username" error={errorAt(errors, "registry/username")} autoComplete="off" />}
                      </form.AppField>
                      <form.AppField name="registry.password">
                        {(field) => <field.Text label="Password or token" description="Stored encrypted and never shown again." error={errorAt(errors, "registry/password")} type="password" autoComplete="new-password" />}
                      </form.AppField>
                    </div>
                  ) : null}
                </>
              ) : null}
            </div>
          </Section>
        ) : null}

        <Section id="placement" title="Where it runs" description="All copies run on the same server." layout="aside">
          <div className={styles.form}>
            <form.AppField name="server_id">
              {(field) => <field.Select label="Server" error={errorAt(errors, "placement/server_id")} options={serverOptions} fallback="auto" />}
            </form.AppField>
            {runtime.data?.mode === "docker" ? <p className={styles.warning}>Add a server for apps under Servers before creating this resource.</p> : null}
          </div>
        </Section>

        {kind !== "volume" ? (
          <Section id="more" title="More options" description="You can also change all of these later in Settings." layout="aside">
            <div className={styles.folds}>
              {(kind === "app" || kind === "service") && !compose ? (
                <Disclosure
                  title="Ports and health check"
                  summary={ports.length ? `${ports.length === 1 ? "1 port" : `${ports.length} ports`}${health ? ", health check on" : ""}` : undefined}
                  defaultOpen={ports.length > 0}
                  invalid={hasError("ports", "health_check")}
                >
                  <div className={styles.form}>
                    <PortsEditor value={ports} onChange={(next) => form.setFieldValue("ports", next)} errors={errors} />
                    <HealthEditor value={health} onChange={(next) => form.setFieldValue("health_check", next)} errors={errors} defaultPort={ports[0]?.container_port} />
                  </div>
                </Disclosure>
              ) : null}
              <Disclosure title={compose || kind === "database" ? "CPU and memory limits" : "Copies and limits"} invalid={hasError("replicas", "limits")}>
                <LimitsEditor value={limits} onChange={(next) => form.setFieldValue("limits", next)} errors={errors} showReplicas={!compose && kind !== "database"} showRestart={!compose && kind !== "database"} />
              </Disclosure>
              {(kind === "app" || kind === "service") && !compose ? (
                <>
                  <Disclosure
                    title="Storage and files"
                    summary={volumes.length + files.length ? `${volumes.length} storage, ${files.length} files` : undefined}
                    defaultOpen={volumes.length + files.length > 0}
                    invalid={hasError("volumes", "files")}
                  >
                    <div className={styles.form}>
                      <VolumesEditor value={volumes} onChange={(next) => form.setFieldValue("volumes", next)} errors={errors} />
                      <FilesEditor value={files} onChange={(next) => form.setFieldValue("files", next)} errors={errors} />
                    </div>
                  </Disclosure>
                  <Disclosure title="Commands before and after a deploy" summary={preDeploy || postDeploy ? "Set" : undefined} defaultOpen={Boolean(preDeploy || postDeploy)} invalid={hasError("pre_deploy", "post_deploy")}>
                    <div className={styles.form}>
                      <HookEditor label="Before a deploy" description="Runs once before the new version starts serving, for example to migrate a database." value={preDeploy} onChange={(next) => form.setFieldValue("pre_deploy", next)} errors={errors} path="pre_deploy" />
                      <HookEditor label="After a deploy" description="Runs once after the new copies are healthy." placeholder={'sh -c "./notify-release"'} value={postDeploy} onChange={(next) => form.setFieldValue("post_deploy", next)} errors={errors} path="post_deploy" />
                    </div>
                  </Disclosure>
                </>
              ) : null}
            </div>
          </Section>
        ) : null}

        <div className={styles.formActions}>
          <Button type="submit" variant="primary" disabled={!name.trim()} pending={pending}>
            Create {label}
          </Button>
          <Link to="/projects/$projectId" params={{ projectId }} search={{ environment: environment.slug }} className="link muted">
            Cancel
          </Link>
          {failure ? (
            <p className={styles.danger} role="alert">
              {failure}
            </p>
          ) : (
            <p className={styles.note}>{kind === "database" ? "It starts right away." : kind === "volume" ? "" : "Nothing runs until you deploy it."}</p>
          )}
        </div>
      </form>
    </>
  )
}
