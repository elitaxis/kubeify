import { ArrowLeft, Lock, Maximize2, Minimize2, X } from "lucide-react"
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react"
import { useFilters } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { Hint } from "@/components/ui/tooltip"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import type { Catalogue, Environment, MyPermissions, Project, Resource } from "@/lib/api/types"
import { useApi, useApiMany } from "@/lib/data"
import { errorMessage } from "@/lib/api/messages"
import { permissionsKey, type Permissions } from "@/lib/workspace"
import { AddList, buildItems, useListNow, type AddItem } from "./add-list"
import { BuildStep } from "./build-step"
import { ComposeStep } from "./compose-step"
import { ConnectGithub } from "./connect-github"
import type { StepContext } from "./context"
import { DatabaseStep } from "./database-step"
import { useCreateFlow, type AwayResult, type Bound, type Outcome } from "./flow"
import { useGithubRepos } from "./github"
import { ImageStep, VolumeStep } from "./image-step"
import { RepoPicker } from "./repo-picker"
import { sourceLabels, type AddQuery, type AddStep } from "./model"
import type { GhostDraft } from "./parts"
import styles from "./create.module.css"

const titles: Record<AddStep, string> = {
  list: "New resource",
  github: "Deploy from GitHub",
  ...sourceLabels,
  database: "New database",
  volume: "New storage",
}


export interface AddPanelProps {
  query: AddQuery
  project: Project
  environment: Environment
  environments: readonly Environment[]
  resources: readonly Resource[]
  perms: Permissions
  phone: boolean
  setStep: (query: AddQuery) => void
  close: () => void
  maximized?: boolean
  onToggleMaximize?: () => void
  switchEnvironment: (slug: string) => void
  setGhost: (draft: GhostDraft | null) => void
  finish: (bound: Bound, outcome: Outcome, options?: { tab?: string; hash?: string }) => void
  finishAway: (bound: Bound, result: AwayResult) => void
}

function sourceTag(resource: Resource): string | null {
  const source = resource.spec.source
  if (!source || source.type === "image") return null
  const repo = source.type === "git" ? null : source.repository
  return repo?.type === "github" ? repo.repository : null
}

export function AddPanel(props: AddPanelProps) {
  const { query, project, environment, environments, resources, perms, phone, setStep, close } = props
  const [{ listQuery, showAll }, setFilter] = useFilters({ listQuery: "", showAll: false })
  const [restore, setRestore] = useState<string | null>(null)
  // Once a step created its resource, the panel says where that resource is, whatever the top bar shows.
  const [boundEnv, setBoundEnv] = useState<string | null>(null)
  const panel = useRef<HTMLDivElement>(null)
  const now = useListNow()
  const github = useGithubRepos(project.org_id)
  const catalogue = useApi<Catalogue>("/databases/catalogue")
  const can = useMemo(
    () => ({ create: perms.can("resource:create"), update: perms.can("resource:update"), deploy: perms.can("deploy:create"), envWrite: perms.can("env:write"), providerManage: perms.can("provider:manage") }),
    [perms],
  )

  // Where else this person may add resources, for "Add to staging instead".
  const otherKeys = useMemo(
    () => (perms.loading || can.create ? [] : environments.filter((env) => env.id !== environment.id).map((env) => permissionsKey({ orgId: project.org_id, projectId: project.id, environmentId: env.id })!)),
    [perms.loading, can.create, environments, environment.id, project.org_id, project.id],
  )
  const others = useApiMany<MyPermissions>(otherKeys)
  const elsewhere = environments.find((env) => env.id !== environment.id && others.get(permissionsKey({ orgId: project.org_id, projectId: project.id, environmentId: env.id })!)?.data?.permissions.includes("resource:create"))

  const deployedIn = useMemo(() => {
    const out: Record<string, string[]> = {}
    for (const resource of resources) {
      const repo = sourceTag(resource)
      if (repo) (out[repo] ??= []).push(resource.name)
    }
    return out
  }, [resources])
  const { all, visible } = useMemo(
    () =>
      buildItems({
        repos: github.repos,
        // A failed request isn't "not connected": the error says so above the list instead.
        connected: !github.loaded || github.connected || Boolean(github.error),
        loading: !github.error && (!github.loaded || github.reposLoading),
        engines: catalogue.data?.engines ?? [],
        deployedIn,
        showAllRepos: showAll,
        now,
      }),
    [github.repos, github.loaded, github.connected, github.error, github.reposLoading, catalogue.data, deployedIn, showAll, now],
  )

  const choose = (item: AddItem) => {
    if (item.step === "loading") return
    if (item.step === "all-repos") {
      setFilter("showAll", true)
      setRestore(null)
      return
    }
    setRestore(item.value)
    setStep({ step: item.step, repo: item.repo?.full_name ?? null, engine: item.engine ?? null })
  }

  const back = useCallback(() => {
    if (query.step === "list") close()
    else setStep({ step: "list" })
  }, [query.step, close, setStep])

  // Focus on arriving at a step: the search or the form's first field; on phones the heading, so no keyboard
  // opens on its own.
  const stepKey = `${query.step}|${query.repo ?? ""}`
  useLayoutEffect(() => {
    const root = panel.current
    if (!root) return
    const heading = root.querySelector<HTMLElement>("[data-panel-heading]")
    const field = root.querySelector<HTMLElement>("[data-add-autofocus='']:not(:disabled)") ?? root.querySelector<HTMLElement>("[data-add-autofocus]:not(:disabled)")
    const target = phone ? heading : query.step === "list" ? root.querySelector<HTMLElement>("[data-add-search]") : field
    ;(target ?? heading)?.focus({ preventScroll: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once per step, not on every phone/query change
  }, [stepKey])

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.defaultPrevented) return
    const target = event.target as HTMLElement
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      const form = panel.current?.querySelector<HTMLFormElement>("form[data-add-form]")
      if (!form) return
      event.preventDefault()
      form.requestSubmit()
      return
    }
    if (event.key !== "Escape") return
    // Open popups (a select's options) close themselves; the search's own Escape clears what's typed first.
    if (target.closest("[role='listbox'], [role='menu'], [role='option']") && !target.closest("[data-add-list]")) return
    if (target.getAttribute("aria-expanded") === "true" && !target.hasAttribute("data-add-search")) return
    if (target.hasAttribute("data-add-search") && (target as HTMLInputElement).value) {
      event.preventDefault()
      setFilter("listQuery", "")
      return
    }
    event.preventDefault()
    // A filled editor is left first, so Escape never throws away where you were typing.
    if (target instanceof HTMLTextAreaElement && target.value) {
      ;(target.closest("details")?.querySelector<HTMLElement>("summary") ?? panel.current?.querySelector<HTMLElement>("[data-panel-heading]"))?.focus()
      return
    }
    back()
  }

  const ctx: Omit<StepContext, "flow"> = {
    project,
    environment,
    environments,
    resources,
    can,
    permsLoading: perms.loading,
    phone,
    switchEnvironment: props.switchEnvironment,
    setGhost: props.setGhost,
    finish: props.finish,
    finishAway: props.finishAway,
    // Everything entered goes into one handoff in session storage; the URL names only the environment and it.
    more: (prefill, options = {}) => {
      const stash = Object.fromEntries(Object.entries({ ...prefill, ...options.stash }).filter((entry): entry is [string, string] => Boolean(entry[1])))
      return { projectId: project.id, environment: environment.slug, stash, note: options.note ?? null }
    },
    goto: (step, extra) => setStep({ step, repo: extra?.repo ?? null, engine: extra?.engine ?? null }),
  }

  const heading = titles[query.step]
  const shownEnv = (query.step !== "list" && boundEnv ? environments.find((env) => env.id === boundEnv) : null) ?? environment
  const denied = !perms.loading && !can.create ? (
    <div className={styles.denied}>
      <Notice tone="idle" title={`You can’t add resources to ${environment.name}`}>
        Your role here doesn’t include adding resources.
        {can.deploy ? " You can still deploy and roll back what’s here." : ""}
        <span className={styles.deniedActions}>
          {elsewhere ? (
            <Button onClick={() => props.switchEnvironment(elsewhere.slug)}>Add to {elsewhere.name} instead</Button>
          ) : null}
          <Link to="/projects/$projectId/settings" params={{ projectId: project.id }} hash="members" className="link">
            Who can add here
          </Link>
        </span>
      </Notice>
    </div>
  ) : null

  return (
    <div ref={panel} className={styles.panel} onKeyDown={onKeyDown}>
      <div className={styles.panelHead}>
        {query.step !== "list" ? (
          <Hint hint="Back to the list (Esc)" side="bottom" className={buttonClass({ variant: "ghost", iconOnly: true })} aria-label="Back to the list" aria-keyshortcuts="Escape" onClick={back} data-add-back="">
            <ArrowLeft aria-hidden="true" />
          </Hint>
        ) : null}
        <h2 id="add-panel-title" tabIndex={-1} className={styles.panelTitle} data-panel-heading="">
          {heading}
        </h2>
        {/* The forms have an Environment field of their own: the head names it only on the list and once something was created. */}
        {query.step === "list" || boundEnv ? (
          <span className={styles.panelWhere}>
            in <span translate="no">{shownEnv.name}</span>
            {shownEnv.protected ? <Lock aria-label="protected" className={styles.lock} /> : null}
          </span>
        ) : null}
        <div className={styles.panelWindow}>
          {!phone && props.onToggleMaximize ? (
            <Hint
              hint={props.maximized ? "Restore panel size" : "Maximize panel"}
              side="bottom"
              className={buttonClass({ variant: "ghost", iconOnly: true })}
              aria-label={props.maximized ? "Restore panel" : "Maximize panel"}
              aria-pressed={props.maximized}
              onClick={props.onToggleMaximize}
              data-panel-maximize=""
            >
              {props.maximized ? <Minimize2 aria-hidden="true" /> : <Maximize2 aria-hidden="true" />}
            </Hint>
          ) : null}
          <Hint
            hint={query.step === "list" ? "Close (Esc)" : "Close"}
            side="bottom"
            className={buttonClass({ variant: "ghost", iconOnly: true })}
            aria-label="Close"
            aria-keyshortcuts={query.step === "list" ? "Escape" : undefined}
            onClick={close}
            data-add-close=""
          >
            <X aria-hidden="true" />
          </Hint>
        </div>
      </div>
      {query.step === "list" ? (
        <AddList
          items={all}
          visible={visible}
          query={listQuery}
          onQueryChange={(value) => setFilter("listQuery", value)}
          restore={restore}
          onChoose={choose}
          canCreate={can.create || perms.loading}
          environment={environment.name}
          githubAccount={github.active.length === 1 ? github.active[0]!.account_login : undefined}
          autoFocus={false}
          notice={
            <>
              {denied}
              {github.error ? <GithubError error={github.error} retry={github.retry} /> : null}
            </>
          }
        />
      ) : (
        <StepBody key={stepKey} ctx={ctx} query={query} github={github} setStep={setStep} denied={denied} onBound={setBoundEnv} deployedIn={deployedIn} />
      )}
    </div>
  )
}

function StepBody({
  ctx: base,
  query,
  github,
  setStep,
  denied,
  onBound,
  deployedIn,
}: {
  ctx: Omit<StepContext, "flow">
  query: AddQuery
  github: ReturnType<typeof useGithubRepos>
  setStep: (query: AddQuery) => void
  denied: React.ReactNode
  onBound: (environmentId: string | null) => void
  deployedIn: Readonly<Record<string, string[]>>
}) {
  // Steps call `finish` once their flow ends; when this step is gone by then, `finishAway` says so in a toast.
  const flow = useCreateFlow(base.finishAway)
  const boundId = flow.state.bound?.environmentId ?? null
  useEffect(() => {
    onBound(boundId)
  }, [onBound, boundId])
  useEffect(() => () => onBound(null), [onBound])
  const alive = useRef(true)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])
  const baseFinish = base.finish
  const finish = useCallback<StepContext["finish"]>(
    (bound, outcome, options) => {
      if (alive.current) baseFinish(bound, outcome, options)
    },
    [baseFinish],
  )
  const ctx: StepContext = { ...base, flow, finish }
  // Once created, the steps belong to that resource's environment, whatever the top bar shows now.
  const bound = flow.state.bound
  const shown = bound ? (base.environments.find((env) => env.id === bound.environmentId) ?? base.environment) : base.environment
  const stepCtx: StepContext = bound ? { ...ctx, environment: shown } : ctx
  const goList = useCallback(() => setStep({ step: "list" }), [setStep])
  const goPicker = useCallback(() => setStep({ step: "github" }), [setStep])
  const pickEngine = useCallback((engine: string) => setStep({ step: "database", engine }), [setStep])

  let body: React.ReactNode
  if (query.step === "github") {
    const known = Boolean(query.repo && github.repos.some((item) => item.full_name === query.repo))
    if (github.error && !known) body = <GithubError error={github.error} retry={github.retry} />
    else if (!github.loaded) body = <SkeletonLines lines={5} label="Loading repositories…" />
    else if (!github.connected) body = <ConnectGithub ctx={stepCtx} onConnected={goPicker} />
    else if (!query.repo) body = <RepoPicker ctx={stepCtx} deployedIn={deployedIn} onChoose={(repo) => setStep({ step: "github", repo })} />
    else {
      const repo = github.repos.find((item) => item.full_name === query.repo) ?? null
      body = repo ? (
        <BuildStep ctx={stepCtx} mode="github" repo={repo} />
      ) : github.reposLoading ? (
        <SkeletonLines lines={5} label="Loading repositories…" />
      ) : (
        <div className={styles.missing}>
          <Notice title={`${query.repo} isn’t in the GitHub installations`} action={<Button onClick={goList}>Back to the list</Button>}>
            The app may have lost access to it. Check the installation’s repositories on GitHub.
          </Notice>
        </div>
      )
    }
  } else if (query.step === "git") body = <BuildStep ctx={stepCtx} mode="git" repo={null} />
  else if (query.step === "image") body = <ImageStep ctx={stepCtx} />
  else if (query.step === "compose") body = <ComposeStep ctx={stepCtx} />
  else if (query.step === "database") body = <DatabaseStep ctx={stepCtx} engine={query.engine ?? null} onEngine={pickEngine} />
  else body = <VolumeStep ctx={stepCtx} />
  return (
    <div className={styles.stepBody}>
      {denied}
      {body}
    </div>
  )
}

// A GitHub request failed (the installations or a repository list): say so, with a way to ask again.
function GithubError({ error, retry }: { error: unknown; retry: () => Promise<void> }) {
  return (
    <div className={styles.githubError}>
      <Notice tone="danger" title="Couldn’t load the GitHub repositories" action={<Button onClick={() => void retry()}>Try again</Button>}>
        {errorMessage(error)}
      </Notice>
    </div>
  )
}
