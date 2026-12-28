import { useSelector } from "@tanstack/react-form"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { useAppForm } from "@/components/ui/app-form"
import { errorAt } from "@/features/resources/spec-fields"
import { api } from "@/lib/api"
import type { Builder, PortConfig, Resource, ResourceSource } from "@/lib/api/types"
import type { StepContext } from "./context"
import { plainVariables, variablesKey } from "./flow"
import { deploySummary } from "./context"
import { DetectCard, detectionBlock, useDetection, type DetectInput } from "./detect"
import type { RepoChoice } from "./github"
import { freeName, gitUrlKind, nameFromUrl, repoName } from "./model"
import { BuildSummary, EnvironmentSelect, FlowFooter, Fold, ServerFold, StepHead, VariablesFold, readOnlyScroll } from "./parts"
import styles from "./create.module.css"

interface BuildDraft {
  name: string
  url: string
  ref: string
  context: string
  builder: Builder
  dockerfile: string
  build_command: string
  start_command: string
  variables: string
  server_id: string
  auto_deploy: boolean
}

function contextOf(root: string): string {
  const trimmed = root.trim().replace(/^\/+/, "").replace(/\/+$/, "")
  return trimmed ? trimmed : "."
}

// The source exactly as create and detect take it. Railpack commands only when Railpack may build it.
function sourceOf(mode: "github" | "git", draft: BuildDraft, repo: RepoChoice | null, forDetect: boolean): ResourceSource | null {
  const railpack = draft.builder !== "dockerfile"
  const build = {
    builder: draft.builder,
    context: contextOf(draft.context),
    dockerfile: draft.dockerfile.trim() || "Dockerfile",
    ...(railpack && draft.build_command.trim() ? { build_command: draft.build_command.trim() } : {}),
    ...(railpack && draft.start_command.trim() ? { start_command: draft.start_command.trim() } : {}),
  }
  const ref = draft.ref.trim()
  if (!ref) return null
  if (mode === "github") {
    if (!repo) return null
    return {
      type: "dockerfile",
      repository: { type: "github", installation_id: repo.installationId, repository: repo.full_name, ref, ...(forDetect ? {} : { auto_deploy: draft.auto_deploy }) },
      ...build,
    }
  }
  if (gitUrlKind(draft.url) === "unknown") return null
  return { type: "git", url: draft.url.trim(), ref, ...build }
}

export function BuildStep({ ctx, mode, repo }: { ctx: StepContext; mode: "github" | "git"; repo: RepoChoice | null }) {
  const { flow, environment } = ctx
  const taken = useMemo(() => ctx.resources.map((item) => item.slug), [ctx.resources])
  // The names taken and the repository are those of the moment it opened: a later list doesn't rename anything.
  const [defaultValues] = useState<BuildDraft>(() => ({
    name: repo ? freeName(repoName(repo.full_name), taken) : "",
    url: "",
    ref: repo?.default_branch ?? "main",
    context: "",
    builder: "auto",
    dockerfile: "Dockerfile",
    build_command: "",
    start_command: "",
    variables: "",
    server_id: "auto",
    auto_deploy: true,
  }))
  // The form holds what's typed; sending it, its errors and Resume are the flow's.
  const form = useAppForm({ defaultValues })
  const draft = useSelector(form.store, (state) => state.values)
  const [nameTouched, setNameTouched] = useState(Boolean(repo))
  const created = Boolean(flow.state.bound)
  const ssh = mode === "git" && gitUrlKind(draft.url) === "ssh"

  const detectSource = sourceOf(mode, draft, repo, true)
  // SSH repositories are read with the resource's deploy key, which is generated in its Settings once it exists.
  // Nothing is detected for someone who can't add a resource here.
  const input: DetectInput | null =
    detectSource && !ssh && ctx.can.create ? { environmentId: environment.id, source: detectSource, appServerId: draft.server_id === "auto" ? null : draft.server_id } : null
  const { detection, retry } = useDetection(input)
  const what = mode === "github" && repo ? `${repo.full_name}@${draft.ref.trim() || "?"}` : `${nameFromUrl(draft.url) || "the repository"}@${draft.ref.trim() || "?"}`

  const { setGhost } = ctx
  const meta = mode === "github" && repo ? `${repo.full_name}@${draft.ref}` : draft.url.replace(/^https?:\/\//, "") || "Git repository"
  useEffect(() => {
    setGhost(created ? null : { name: draft.name.trim() || "new app", kind: "app", meta, status: "Not deployed yet" })
  }, [setGhost, created, draft.name, meta])
  useEffect(() => () => setGhost(null), [setGhost])

  const variables = plainVariables(draft.variables)
  // The server refused the variables as sent: the editor opens again, and Resume waits for a change.
  const varsEditable = flow.state.refusedVariables !== null
  const resumeBlocked = varsEditable && variablesKey(variables) === flow.state.refusedVariables ? "Correct the variables to resume." : null
  const names = deploySummary(draft.name.trim(), ctx)
  const blocked = !ctx.can.create
    ? `You can’t add resources to ${environment.name}.`
    : !draft.name.trim()
      ? "Give it a name to deploy."
      : !draft.ref.trim()
        ? "Enter a branch to deploy."
        : mode === "git" && gitUrlKind(draft.url) === "unknown"
          ? "Enter the repository’s address: https://… or git@host:owner/repo.git."
          : ssh
            ? null
            : detectionBlock(detection, what)

  const action = ssh
    ? { label: `Create ${draft.name.trim() || "it"}`, blocked, summary: "Creates it without deploying, then opens its settings so you can generate the deploy key." }
    : { label: names.label, blocked, summary: names.summary }

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (flow.state.phase === "running") return
    if (flow.state.phase === "failed" && flow.state.bound) {
      const done = await flow.resume(flow.state.failed === "variables" ? { variables } : {})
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
      variables,
      deploy: !ssh && ctx.can.deploy,
      create: () =>
        api.post<Resource>(`/environments/${environment.id}/resources`, {
          kind: "app",
          name,
          slug: null,
          placement: draft.server_id === "auto" ? {} : { server_id: draft.server_id },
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
    ref: draft.ref.trim(),
    context: contextOf(draft.context),
    dockerfile: draft.dockerfile.trim(),
    builder: draft.builder,
    build_command: draft.build_command.trim(),
    start_command: draft.start_command.trim(),
    server: draft.server_id === "auto" ? null : draft.server_id,
    auto_deploy: mode === "github" ? String(draft.auto_deploy) : null,
    },
    { note: variables ? "Pasted variables don’t carry over. Add them under Settings → Variables after creating." : null },
  )

  const rootField = (
    <form.AppField name="context">
      {(field) => (
        <field.Text
          label="Folder to build from"
          description="The folder with the app, starting from the top of the repository. Leave empty for the whole repository."
          error={errorAt(flow.state.fieldErrors, "source/context")}
          mono
          placeholder="/"
          spellCheck={false}
          autoCapitalize="off"
          name="root-directory"
        />
      )}
    </form.AppField>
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
          name={draft.name}
          onName={(value) => {
            setNameTouched(true)
            form.setFieldValue("name", value)
          }}
          nameError={nameError}
          placeholder={mode === "github" ? "docs" : "api"}
        >
          <form.AppField name="ref">{(field) => <field.Text label="Branch" mono spellCheck={false} autoCapitalize="off" name="branch" />}</form.AppField>
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>

        {mode === "git" ? (
          <form.AppField
            name="url"
            listeners={{
              onChange: ({ value }) => {
                if (nameTouched) return
                const base = nameFromUrl(value)
                form.setFieldValue("name", base ? freeName(base, taken) : "")
              },
            }}
          >
            {(field) => (
              <field.Text
                label="Repository URL"
                description="HTTPS addresses are read right away. SSH ones need a deploy key, which you generate in the app’s settings after creating it."
                error={errorAt(flow.state.fieldErrors, "source/url")}
                mono
                placeholder="https://git.example.com/acme/api.git"
                spellCheck={false}
                autoCapitalize="off"
                name="repository-url"
                data-add-autofocus=""
              />
            )}
          </form.AppField>
        ) : null}

        {ssh ? (
          <section className={styles.detect} aria-labelledby="ssh-heading">
            <div className={styles.detectHead}>
              <h3 id="ssh-heading">Build</h3>
            </div>
            <div className={styles.detectBox}>
              <p className={styles.detectLead}>
                <span>Build details appear once Kubeify can read the repository</span>
              </p>
              <p className={styles.detectText}>
                SSH repositories are read with a deploy key that belongs to the app. Create the app here and its settings open on Repository access. Generate the deploy key there, add it to the repository, then deploy. For a private HTTPS repository, use More options and add a token.
              </p>
            </div>
          </section>
        ) : (
          <DetectCard detection={detection} branch={draft.ref.trim()} onRetry={retry} fix={rootProblem ? rootField : undefined} />
        )}
        </fieldset>

        <div className={styles.folds}>
        <fieldset className={styles.group} disabled={created}>
        <Fold title="Build and start" summary={<BuildSummary root={draft.context} builder={draft.builder} />}>
          {rootField}
          <form.AppField name="builder">
            {(field) => (
              <field.Segments
                label="Build with"
                description="Automatic uses the Dockerfile when there is one, otherwise Railpack."
                error={errorAt(flow.state.fieldErrors, "source/builder")}
                options={[
                  { value: "auto", label: "Automatic" },
                  { value: "dockerfile", label: "Dockerfile" },
                  { value: "railpack", label: "Railpack" },
                ]}
              />
            )}
          </form.AppField>
          {draft.builder !== "railpack" ? (
            <form.AppField name="dockerfile">
              {(field) => (
                <field.Text
                  label="Dockerfile"
                  description="Its path, starting from the folder to build from."
                  error={errorAt(flow.state.fieldErrors, "source/dockerfile")}
                  mono
                  spellCheck={false}
                  autoCapitalize="off"
                  name="dockerfile"
                />
              )}
            </form.AppField>
          ) : null}
          {draft.builder !== "dockerfile" ? (
            <div className={styles.pair}>
              <form.AppField name="build_command">
                {(field) => <field.Text label="Build command" description="Railpack only. Leave empty to detect it." mono placeholder="pnpm build" spellCheck={false} autoCapitalize="off" name="build-command" />}
              </form.AppField>
              <form.AppField name="start_command">
                {(field) => <field.Text label="Start command" description="Railpack only. Leave empty to detect it." mono placeholder="pnpm start" spellCheck={false} autoCapitalize="off" name="start-command" />}
              </form.AppField>
            </div>
          ) : null}
        </Fold>
        </fieldset>
        <fieldset className={styles.group} disabled={created && !varsEditable}>
          <VariablesFold value={draft.variables} onChange={(value) => form.setFieldValue("variables", value)} canWrite={ctx.can.envWrite} open={varsEditable} />
        </fieldset>
        <fieldset className={styles.group} disabled={created}>
          <ServerFold value={draft.server_id} onChange={(value) => form.setFieldValue("server_id", value)} error={errorAt(flow.state.fieldErrors, "placement/server_id")} />
        </fieldset>
        </div>
        <fieldset className={styles.group} disabled={created}>
        {mode === "github" ? (
          <div className={styles.switchRow}>
            <form.AppField name="auto_deploy">
              {(field) => <field.Switch label={`Deploy on every push to ${draft.ref.trim() || "the branch"}`} description="Commits with [skip deploy] in the message don’t deploy." />}
            </form.AppField>
          </div>
        ) : null}
        </fieldset>
        </div>
      </div>
      <FlowFooter flow={flow.state} action={action} more={more} environment={environment.name} resumeBlocked={resumeBlocked} />
    </form>
  )
}
