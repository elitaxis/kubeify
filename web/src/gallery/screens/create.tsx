"use client"

import { ArrowLeft, Maximize2, Minimize2, X } from "lucide-react"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { buttonClass } from "@/components/ui/button-class"
import { FormField, Segmented, SwitchField, TextInput } from "@/components/ui/forms"
import { Hint } from "@/components/ui/tooltip"
import { notify } from "@/components/ui/toast"
import { AddList, buildItems, type AddItem } from "@/features/create/add-list"
import { DetectCard, detectionBlock, type Detection } from "@/features/create/detect"
import type { FlowState } from "@/features/create/flow"
import type { RepoChoice } from "@/features/create/github"
import { repoName } from "@/features/create/model"
import { BuildSummary, EnvironmentSelect, FlowFooter, Fold, StepHead, type GhostDraft } from "@/features/create/parts"
import type { CatalogueEngine, DetectSourceResponse, Environment } from "@/lib/api/types"
import { useNow } from "@/lib/data"
import { readOnlyScroll } from "@/features/create/parts"
import styles from "@/features/create/create.module.css"

const MIN = 60_000

const sampleEnvironments = [{ id: "e-prod", slug: "production", name: "production", protected: true }] as unknown as Environment[]

function sampleRepos(now: number): RepoChoice[] {
  const repo = (full: string, ago: number | null, index: number): RepoChoice => ({
    installationId: "sample",
    repository_id: index,
    full_name: full,
    private: false,
    default_branch: "main",
    html_url: `https://github.com/${full}`,
    archived: false,
    pushed_at: ago === null ? null : new Date(now - ago * MIN).toISOString(),
  })
  return [repo("larchwood/docs", 12, 1), repo("larchwood/api", 48, 2), repo("larchwood/search", 120, 3), repo("larchwood/platform", 300, 4), repo("larchwood/web", 1560, 5), repo("larchwood/old-site", null, 6)]
}

const engines: CatalogueEngine[] = [
  { engine: "postgres", label: "PostgreSQL", port: 5432, backup_method: "pg_dump", versions: [{ version: "17", image: "postgres:17", default: true }] },
  { engine: "mysql", label: "MySQL", port: 3306, backup_method: "mysqldump", versions: [{ version: "8.4", image: "mysql:8.4", default: true }] },
  { engine: "redis", label: "Redis", port: 6379, backup_method: "redis_rdb", versions: [{ version: "8", image: "redis:8", default: true }] },
]

const base = { requested_builder: "auto" as const, commit: "4f2a91c0d1e2", server_id: null, warnings: [] }
const detections: Record<string, DetectSourceResponse> = {
  "larchwood/docs": {
    ...base,
    builder: "railpack",
    dockerfile_path: null,
    port: 8080,
    problems: [],
    railpack: { providers: ["node"], framework: "next", language_version: "22.23.5", package_manager: "pnpm", build_command: "pnpm build", start_command: "pnpm start", version: "0.43.1" },
  },
  "larchwood/search": { ...base, builder: "dockerfile", dockerfile_path: "Dockerfile", port: 8080, problems: [], railpack: null },
  "larchwood/platform": {
    ...base,
    builder: null,
    dockerfile_path: null,
    port: null,
    railpack: null,
    problems: [{ code: "nothing_to_build", message: "Nothing to build at the repository root.", hint: "There’s no Dockerfile, and Railpack found no package.json, go.mod, Cargo.toml, pyproject.toml or other app files there. If the app lives in a subfolder, set the folder to build from." }],
  },
}

const resumeFlow = (name: string): FlowState => ({
  phase: "failed",
  bound: { id: "sample", slug: name, name, orgId: "sample", environmentId: "sample", environmentName: "production" },
  steps: [
    { key: "create", label: `Create ${name}`, state: "done" },
    { key: "variables", label: "Set 2 variables", state: "failed" },
    { key: "deploy", label: "Start deploy #1", state: "waiting" },
  ],
  failed: "variables",
  error: "Kubeify didn’t answer within 30 seconds. Nothing was deployed.",
  fieldErrors: {},
  outcome: null,
  refusedVariables: null,
})

const idleFlow: FlowState = { phase: "idle", bound: null, steps: [], failed: null, error: null, fieldErrors: {}, outcome: null, refusedVariables: null }

// The add panel with sample data: the ranked list, and a repository with what detection found (Railpack, a
// Dockerfile, or nothing to build). Deploy shows the Resume state a failed step leaves.
export function CreateMock({
  onClose,
  onGhost,
  maximized = false,
  onToggleMaximize,
}: {
  onClose: () => void
  onGhost: (draft: GhostDraft | null) => void
  maximized?: boolean
  onToggleMaximize?: () => void
}) {
  const now = useNow(60_000) || Date.UTC(2026, 11, 6, 12)
  const repos = useMemo(() => sampleRepos(now), [now])
  const [query, setQuery] = useState("")
  const [repo, setRepo] = useState<RepoChoice | null>(null)
  const [restore, setRestore] = useState<string | null>(null)
  const { all, visible } = buildItems({ repos, connected: true, engines, deployedIn: { "larchwood/api": ["api", "worker"] }, showAllRepos: false, now })

  const choose = (item: AddItem) => {
    setRestore(item.value)
    if (item.repo) setRepo(item.repo)
    else notify.success(`${item.label} opens its own short form`, { description: "Sample only: repositories are filled in here." })
  }

  return (
    <div className={styles.panel}>
      <div className={styles.panelHead}>
        {repo ? (
          <button type="button" className={buttonClass({ variant: "ghost", iconOnly: true })} aria-label="Back to the list" onClick={() => setRepo(null)}>
            <ArrowLeft aria-hidden="true" />
          </button>
        ) : null}
        <h2 id="sample-add-title" tabIndex={-1} className={styles.panelTitle} data-panel-heading="">
          {repo ? "Deploy from GitHub" : "New resource"}
        </h2>
        <span className={styles.panelWhere}>in production</span>
        <div className={styles.panelWindow}>
          <span className={styles.panelHint} aria-hidden="true">
            <kbd>esc</kbd> {repo ? "back" : "close"}
          </span>
          {onToggleMaximize ? (
            <Hint
              hint={maximized ? "Restore panel size" : "Maximize panel"}
              side="bottom"
              className={buttonClass({ variant: "ghost", iconOnly: true })}
              aria-label={maximized ? "Restore panel" : "Maximize panel"}
              aria-pressed={maximized}
              onClick={onToggleMaximize}
              data-panel-maximize=""
            >
              {maximized ? <Minimize2 aria-hidden="true" /> : <Maximize2 aria-hidden="true" />}
            </Hint>
          ) : null}
          <Hint hint="Close (Esc)" side="bottom" className={buttonClass({ variant: "ghost", iconOnly: true })} aria-label="Close" onClick={onClose}>
            <X aria-hidden="true" />
          </Hint>
        </div>
      </div>
      {repo ? (
        <SampleRepoForm key={repo.full_name} repo={repo} onGhost={onGhost} />
      ) : (
        <AddList items={all} visible={visible} query={query} onQueryChange={setQuery} restore={restore} onChoose={choose} canCreate environment="production" githubAccount="larchwood" autoFocus={false} />
      )}
    </div>
  )
}

function SampleRepoForm({ repo, onGhost }: { repo: RepoChoice; onGhost: (draft: GhostDraft | null) => void }) {
  const [name, setName] = useState(repoName(repo.full_name))
  const [branch, setBranch] = useState(repo.default_branch)
  const [flow, setFlow] = useState<FlowState>(idleFlow)
  const result = detections[repo.full_name] ?? detections["larchwood/docs"]!
  const detection: Detection = { status: "done", result }
  const blocked = detectionBlock(detection, `${repo.full_name}@${branch}`)
  useEffect(() => {
    onGhost(flow.bound ? null : { name: name || "new app", kind: "app", meta: `${repo.full_name}@${branch}`, status: "Not deployed yet" })
  }, [onGhost, name, repo.full_name, branch, flow.bound])
  useEffect(() => () => onGhost(null), [onGhost])
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (flow.phase === "failed") notify.success("Resume continues from “Set 2 variables”", { description: "Sample only." })
    else if (!blocked) setFlow(resumeFlow(name))
  }
  return (
    <form className={styles.form} noValidate onSubmit={submit}>
      <div className={styles.formScroll} {...readOnlyScroll(Boolean(flow.bound))}>
        <fieldset className={styles.formBody} disabled={Boolean(flow.bound)}>
        <legend className="visually-hidden">Deploy {repo.full_name}</legend>
        <StepHead name={name} onName={setName} placeholder="docs">
          <FormField label="Branch">
            <TextInput mono value={branch} onValueChange={(value: string) => setBranch(value)} />
          </FormField>
          <EnvironmentSelect environments={sampleEnvironments} current={sampleEnvironments[0]!} onSelect={() => undefined} />
        </StepHead>
        <DetectCard
          detection={detection}
          branch={branch}
          onRetry={() => notify.success("Checking again", { description: "Sample only." })}
          fix={
            result.problems.length ? (
              <FormField label="Folder to build from" description="The folder with the app, starting from the top of the repository. Leave empty for the whole repository.">
                <TextInput mono placeholder="apps/docs" />
              </FormField>
            ) : undefined
          }
        />
        <div className={styles.folds}>
        <Fold title="Build and start" summary={<BuildSummary root="" builder="auto" />}>
          <FormField label="Build with">
            <Segmented aria-label="Build with" defaultValue="auto" options={[{ value: "auto", label: "Automatic" }, { value: "dockerfile", label: "Dockerfile" }, { value: "railpack", label: "Railpack" }]} />
          </FormField>
        </Fold>
        <Fold title="Variables" summary="None">
          <p className={styles.note}>Paste one NAME=value per line. They’re set before the first deploy.</p>
        </Fold>
        <Fold title="Server" summary="Chosen automatically">
          <p className={styles.note}>The server with the most free memory, unless you pick one.</p>
        </Fold>
        </div>
        <div className={styles.switchRow}>
          <SwitchField label={`Deploy on every push to ${branch}`} description="Commits with [skip deploy] in the message don’t deploy." defaultChecked />
        </div>
      </fieldset>
      </div>
      <FlowFooter flow={flow} action={{ label: "Request deploy", blocked, summary: `Creates ${name} in production. Its deploy waits for approval.` }} environment="production" />
    </form>
  )
}
