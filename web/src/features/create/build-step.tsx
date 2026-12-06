"use client"

import { FolderGit2, GitBranch, KeyRound } from "lucide-react"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { FormField, Segmented, SwitchField, TextInput } from "@/components/ui/forms"
import { errorAt } from "@/features/resources/spec-fields"
import { api } from "@/lib/api"
import type { Builder, PortConfig, Resource, ResourceSource } from "@/lib/api/types"
import type { StepContext } from "./context"
import { deploySummary } from "./context"
import { DetectCard, detectionBlock, useDetection, type DetectInput } from "./detect"
import type { RepoChoice } from "./github"
import { buildSummary, dotenvNames, freeName, gitUrlKind, nameFromUrl, repoName } from "./model"
import { EnvironmentSelect, FlowFooter, Fold, ServerFold, StepHead, VariablesFold, readOnlyScroll } from "./parts"
import styles from "./create.module.css"

interface BuildDraft {
  name: string
  url: string
  branch: string
  root: string
  builder: Builder
  dockerfile: string
  buildCommand: string
  startCommand: string
  variables: string
  server: string
  autoDeploy: boolean
}

function context(root: string): string {
  const trimmed = root.trim().replace(/^\/+/, "").replace(/\/+$/, "")
  return trimmed ? trimmed : "."
}

// The source exactly as create and detect take it. Railpack commands only when Railpack may build it.
function sourceOf(mode: "github" | "git", draft: BuildDraft, repo: RepoChoice | null, forDetect: boolean): ResourceSource | null {
  const railpack = draft.builder !== "dockerfile"
  const build = {
    builder: draft.builder,
    context: context(draft.root),
    dockerfile: draft.dockerfile.trim() || "Dockerfile",
    ...(railpack && draft.buildCommand.trim() ? { build_command: draft.buildCommand.trim() } : {}),
    ...(railpack && draft.startCommand.trim() ? { start_command: draft.startCommand.trim() } : {}),
  }
  const ref = draft.branch.trim()
  if (!ref) return null
  if (mode === "github") {
    if (!repo) return null
    return {
      type: "dockerfile",
      repository: { type: "github", installation_id: repo.installationId, repository: repo.full_name, ref, ...(forDetect ? {} : { auto_deploy: draft.autoDeploy }) },
      ...build,
    }
  }
  if (gitUrlKind(draft.url) === "unknown") return null
  return { type: "git", url: draft.url.trim(), ref, ...build }
}

export function BuildStep({ ctx, mode, repo }: { ctx: StepContext; mode: "github" | "git"; repo: RepoChoice | null }) {
  const { flow, environment } = ctx
  const taken = useMemo(() => ctx.resources.map((item) => item.slug), [ctx.resources])
  const [draft, setDraft] = useState<BuildDraft>(() => ({
    name: repo ? freeName(repoName(repo.full_name), taken) : "",
    url: "",
    branch: repo?.default_branch ?? "main",
    root: "",
    builder: "auto",
    dockerfile: "Dockerfile",
    buildCommand: "",
    startCommand: "",
    variables: "",
    server: "auto",
    autoDeploy: true,
  }))
  const [nameTouched, setNameTouched] = useState(Boolean(repo))
  const set = (patch: Partial<BuildDraft>) => setDraft((current) => ({ ...current, ...patch }))
  const created = Boolean(flow.state.bound)
  const ssh = mode === "git" && gitUrlKind(draft.url) === "ssh"

  const detectSource = sourceOf(mode, draft, repo, true)
  // SSH repositories are read with the resource's deploy key, which is generated in its Settings once it exists.
  // Nothing is detected for someone who can't add a resource here.
  const input: DetectInput | null =
    detectSource && !ssh && ctx.can.create ? { environmentId: environment.id, source: detectSource, buildServerId: draft.server === "auto" ? null : draft.server } : null
  const { detection, retry } = useDetection(input)
  const what = mode === "github" && repo ? `${repo.full_name}@${draft.branch.trim() || "?"}` : `${nameFromUrl(draft.url) || "the repository"}@${draft.branch.trim() || "?"}`

  const { setGhost } = ctx
  const meta = mode === "github" && repo ? `${repo.full_name}@${draft.branch}` : draft.url.replace(/^https?:\/\//, "") || "Git repository"
  useEffect(() => {
    setGhost(created ? null : { name: draft.name.trim() || "new app", kind: "app", meta, status: "Not deployed yet" })
  }, [setGhost, created, draft.name, meta])
  useEffect(() => () => setGhost(null), [setGhost])

  const variables = { text: draft.variables, count: dotenvNames(draft.variables).length }
  // The server refused the variables as sent: the editor opens again, and Resume waits for a change.
  const varsEditable = flow.state.refusedVariables !== null
  const resumeBlocked = varsEditable && draft.variables === flow.state.refusedVariables ? "Correct the variables to resume." : null
  const names = deploySummary(draft.name.trim(), ctx)
  const blocked = !ctx.can.create
    ? `You can’t add resources to ${environment.name}.`
    : !draft.name.trim()
      ? "Give it a name to deploy."
      : !draft.branch.trim()
        ? "Enter a branch to deploy."
        : mode === "git" && gitUrlKind(draft.url) === "unknown"
          ? "Enter the repository’s URL: https://… or git@host:owner/repo.git."
          : ssh
            ? null
            : detectionBlock(detection, what)

  const action = ssh
    ? { label: `Create ${draft.name.trim() || "it"}`, icon: "create" as const, blocked, summary: "Creates it without deploying and opens its Settings, where Generate deploy key makes the key to add to the repository." }
    : { label: names.label, icon: "deploy" as const, blocked, summary: names.summary }

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (flow.state.phase === "running") return
    if (flow.state.phase === "failed" && flow.state.bound) {
      const done = await flow.resume(flow.state.failed === "variables" ? { variables: variables.count ? variables : null } : {})
      if (done) ctx.finish(done.bound, done.outcome)
      return
    }
    if (blocked) return
    const source = sourceOf(mode, draft, repo, false)
    if (!source) return
    const detected = detection?.status === "done" ? detection.result : null
    const ports: PortConfig[] = detected?.builder === "dockerfile" && detected.port ? [{ container_port: detected.port }] : []
    const name = draft.name.trim()
    const done = await flow.start({
      orgId: ctx.project.org_id,
      environmentId: environment.id,
      environmentName: environment.name,
      name,
      variables: variables.count ? variables : null,
      deploy: !ssh && ctx.can.deploy,
      create: () =>
        api.post<Resource>(`/environments/${environment.id}/resources`, {
          kind: "app",
          name,
          slug: null,
          placement: draft.server === "auto" ? {} : { server_id: draft.server },
          spec: { source, ports },
        }),
    })
    if (done) ctx.finish(done.bound, done.outcome, ssh ? { tab: "settings", hash: "repository" } : undefined)
  }

  const nameError = errorAt(flow.state.fieldErrors, "name") ?? errorAt(flow.state.fieldErrors, "slug")
  const more = ctx.more(
    {
    kind: "app",
    name: draft.name.trim(),
    source: mode === "github" ? "github" : "dockerfile",
    installation: repo?.installationId,
    repository: repo?.full_name,
    url: mode === "git" ? draft.url.trim() : null,
    ref: draft.branch.trim(),
    context: context(draft.root),
    dockerfile: draft.dockerfile.trim(),
    builder: draft.builder,
    build_command: draft.buildCommand.trim(),
    start_command: draft.startCommand.trim(),
    server: draft.server === "auto" ? null : draft.server,
    auto_deploy: mode === "github" ? String(draft.autoDeploy) : null,
    },
    { note: variables.count ? "Pasted variables don’t carry over: add them in Environment after creating." : null },
  )

  const rootField = (
    <FormField label="Root directory" description="The folder with the app, from the repository root." error={errorAt(flow.state.fieldErrors, "source/context")}>
      <TextInput mono value={draft.root} onValueChange={(value: string) => set({ root: value })} placeholder="/" spellCheck={false} autoCapitalize="off" name="root-directory" />
    </FormField>
  )
  const problemCodes = detection?.status === "done" ? detection.result.problems.map((problem) => problem.code) : []
  const rootProblem = problemCodes.some((code) => ["nothing_to_build", "build_context_missing", "dockerfile_missing", "railpack_failed"].includes(code))

  return (
    <form className={styles.form} data-add-form="" noValidate onSubmit={submit}>
      <div className={styles.formScroll} {...readOnlyScroll(created && !varsEditable)}>
        <div className={styles.formBody}>
        <fieldset className={styles.group} disabled={created}>
        <legend className="visually-hidden">{mode === "github" ? `Deploy ${repo?.full_name ?? "a repository"}` : "Deploy from a Git URL"}</legend>
        <StepHead
          icon={mode === "github" ? FolderGit2 : GitBranch}
          name={draft.name}
          onName={(value) => {
            setNameTouched(true)
            set({ name: value })
          }}
          nameError={nameError}
          placeholder={mode === "github" ? "docs" : "api"}
        >
          {mode === "github" && repo ? (
            <span className={`${styles.source} mono`} translate="no">
              <FolderGit2 aria-hidden="true" />
              {repo.full_name}
            </span>
          ) : null}
          <span className={styles.branch}>
            <GitBranch aria-hidden="true" />
            <TextInput mono aria-label="Branch" value={draft.branch} onValueChange={(value: string) => set({ branch: value })} spellCheck={false} autoCapitalize="off" name="branch" />
          </span>
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>

        {mode === "git" ? (
          <FormField label="Repository URL" description="HTTPS repositories are read right away. SSH ones need a deploy key, generated in its Settings after creating it." error={errorAt(flow.state.fieldErrors, "source/url")}>
            <TextInput
              mono
              value={draft.url}
              onValueChange={(value: string) => {
                const base = nameFromUrl(value)
                set({ url: value, ...(nameTouched ? {} : { name: base ? freeName(base, taken) : "" }) })
              }}
              placeholder="https://git.example.com/acme/api.git"
              spellCheck={false}
              autoCapitalize="off"
              name="repository-url"
              data-add-autofocus=""
            />
          </FormField>
        ) : null}

        {ssh ? (
          <section className={styles.detect} aria-labelledby="ssh-heading">
            <div className={styles.detectHead}>
              <h3 id="ssh-heading">Build</h3>
            </div>
            <div className={styles.detectBox}>
              <p className={styles.detectLead}>
                <KeyRound aria-hidden="true" />
                <span>SSH repository: detected once it can be read</span>
              </p>
              <p className={styles.detectText}>
                Kubeify reads SSH repositories with the resource’s own deploy key. Create it here; its Settings open on Repository access, where Generate deploy key makes the
                key to add to the repository. Then deploy. A private HTTPS repository with a token works from More options.
              </p>
            </div>
          </section>
        ) : (
          <DetectCard detection={detection} branch={draft.branch.trim()} onRetry={retry} fix={rootProblem ? rootField : undefined} />
        )}
        </fieldset>

        <div className={styles.folds}>
        <fieldset className={styles.group} disabled={created}>
        <Fold title="Build and run" summary={buildSummary(draft.root, draft.builder)}>
          {rootField}
          <FormField label="Builder" description="Auto: the Dockerfile when there is one, else Railpack." error={errorAt(flow.state.fieldErrors, "source/builder")}>
            <Segmented
              aria-label="Builder"
              value={draft.builder}
              onValueChange={(next: string | null) => next && set({ builder: next as Builder })}
              options={[
                { value: "auto", label: "Auto" },
                { value: "dockerfile", label: "Dockerfile" },
                { value: "railpack", label: "Railpack" },
              ]}
            />
          </FormField>
          {draft.builder !== "railpack" ? (
            <FormField label="Dockerfile" description="Path from the root directory." error={errorAt(flow.state.fieldErrors, "source/dockerfile")}>
              <TextInput mono value={draft.dockerfile} onValueChange={(value: string) => set({ dockerfile: value })} spellCheck={false} autoCapitalize="off" name="dockerfile" />
            </FormField>
          ) : null}
          {draft.builder !== "dockerfile" ? (
            <div className={styles.pair}>
              <FormField label="Build command" description="Railpack only. Empty: detected.">
                <TextInput mono value={draft.buildCommand} onValueChange={(value: string) => set({ buildCommand: value })} placeholder="pnpm build" spellCheck={false} autoCapitalize="off" name="build-command" />
              </FormField>
              <FormField label="Start command" description="Railpack only. Empty: detected.">
                <TextInput mono value={draft.startCommand} onValueChange={(value: string) => set({ startCommand: value })} placeholder="pnpm start" spellCheck={false} autoCapitalize="off" name="start-command" />
              </FormField>
            </div>
          ) : null}
        </Fold>
        </fieldset>
        <fieldset className={styles.group} disabled={created && !varsEditable}>
          <VariablesFold value={draft.variables} onChange={(value) => set({ variables: value })} canWrite={ctx.can.envWrite} open={varsEditable} />
        </fieldset>
        <fieldset className={styles.group} disabled={created}>
          <ServerFold value={draft.server} onChange={(value) => set({ server: value })} error={errorAt(flow.state.fieldErrors, "placement/server_id")} />
        </fieldset>
        </div>
        <fieldset className={styles.group} disabled={created}>
        {mode === "github" ? (
          <div className={styles.switchRow}>
            <SwitchField
              label={`Deploy on every push to ${draft.branch.trim() || "the branch"}`}
              description="Commits with [skip deploy] in the message are skipped."
              checked={draft.autoDeploy}
              onCheckedChange={(checked: boolean) => set({ autoDeploy: checked })}
            />
          </div>
        ) : null}
        </fieldset>
        </div>
      </div>
      <FlowFooter flow={flow.state} action={action} more={more} environment={environment.name} resumeBlocked={resumeBlocked} />
    </form>
  )
}
