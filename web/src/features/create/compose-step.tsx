import { useSelector } from "@tanstack/react-form"
import { CircleAlert, TriangleAlert } from "lucide-react"
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react"
import { useAppForm } from "@/components/ui/app-form"
import { DataTable } from "@/components/ui/data-table"
import { FormField, Segmented, SelectInput, TextInput } from "@/components/ui/forms"
import { StatusDot } from "@/components/ui/status"
import { problemLine } from "@/features/resources/compose-problems"
import { errorAt } from "@/features/resources/spec-fields"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ComposeService, ComposeValidation, Resource, ResourceSource } from "@/lib/api/types"
import { plural } from "@/lib/format"
import type { StepContext } from "./context"
import { splitVariables, variablesKey } from "./flow"
import { deploySummary } from "./context"
import { useGithubRepos } from "./github"
import { composeDefaults, composePlainNames, freeName, lineForPath, repoPathProblem } from "./model"
import { EnvironmentSelect, FlowFooter, StepHead, readOnlyScroll } from "./parts"
import styles from "./create.module.css"

type Check = { status: "checking" } | { status: "done"; result: ComposeValidation } | { status: "failed"; error: string }

// compose/validate is the authority: every change is checked again after a pause, and an answer for text that
// has changed since is dropped.
function useComposeCheck(environmentId: string, text: string): Check | null {
  const key = text.trim() ? `${environmentId}\u0000${text}` : null
  const [answer, setAnswer] = useState<{ key: string; check: Exclude<Check, { status: "checking" }> } | null>(null)
  const latest = useRef(key)
  useEffect(() => {
    latest.current = key
  })
  useEffect(() => {
    if (!key) return
    const controller = new AbortController()
    const timer = window.setTimeout(async () => {
      try {
        const result = await api.post<ComposeValidation>(`/environments/${environmentId}/compose/validate`, { compose: text, repository: false }, { signal: controller.signal })
        if (latest.current === key) setAnswer({ key, check: { status: "done", result } })
      } catch (caught) {
        if (controller.signal.aborted || latest.current !== key) return
        setAnswer({ key, check: { status: "failed", error: errorMessage(caught) } })
      }
    }, 500)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [key, environmentId, text])
  if (!key) return null
  return answer && answer.key === key ? answer.check : { status: "checking" }
}

function quote(value: string): string {
  return `"${value.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("\n", "\\n")}"`
}

// The pasted file with line numbers; lines a problem points at are marked.
function ComposeEditor({ value, onChange, marked, editorRef }: { value: string; onChange: (value: string) => void; marked: ReadonlySet<number>; editorRef: React.RefObject<HTMLTextAreaElement | null> }) {
  const gutter = useRef<HTMLDivElement>(null)
  const count = Math.max(value.split("\n").length, 12)
  return (
    <div className={styles.editor}>
      <div ref={gutter} className={styles.gutter} aria-hidden="true">
        {Array.from({ length: count }, (_, index) => (
          <span key={index} data-error={marked.has(index + 1) ? "" : undefined}>
            {index + 1}
          </span>
        ))}
      </div>
      <textarea
        ref={editorRef}
        className={styles.editorText}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onScroll={(event) => {
          if (gutter.current) gutter.current.scrollTop = event.currentTarget.scrollTop
        }}
        spellCheck={false}
        wrap="off"
        name="compose"
        aria-label="compose.yaml"
        aria-describedby="compose-result"
        aria-invalid={marked.size > 0 || undefined}
        placeholder={"services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"80\""}
        data-add-autofocus=""
      />
    </div>
  )
}

export function ComposeStep({ ctx }: { ctx: StepContext }) {
  const { flow, environment } = ctx
  const taken = useMemo(() => ctx.resources.map((item) => item.slug), [ctx.resources])
  const [defaultValues] = useState(() => ({
    name: freeName("stack", taken),
    from: "paste" as "paste" | "repository",
    inline: "",
    // What the file's variables are set to, by name.
    values: {} as Record<string, string>,
    repository: null as string | null,
    url: "",
    ref: "main",
    path: "",
  }))
  // The form holds what's typed; sending it, its errors and Resume are the flow's.
  const form = useAppForm({ defaultValues })
  const { name, from, inline: text, values, repository: repo, url, ref: branch, path } = useSelector(form.store, (state) => state.values)
  const editor = useRef<HTMLTextAreaElement>(null)
  const github = useGithubRepos(ctx.project.org_id)
  const created = Boolean(flow.state.bound)
  const check = useComposeCheck(environment.id, from === "paste" ? text : "")
  const result = check?.status === "done" ? check.result : null

  const defaults = useMemo(() => composeDefaults(text), [text])
  const unset = useMemo(() => [...new Set(result?.unknown_variables ?? [])], [result])
  const required = unset.filter((variable) => !defaults.has(variable))
  const blank = required.filter((variable) => !values[variable]?.trim())
  const problems = useMemo(
    () => (result && !result.valid ? result.errors.map((problem) => ({ ...problem, line: lineForPath(text, problem.field) })) : []),
    [result, text],
  )
  const marked = useMemo(() => new Set(problems.map((problem) => problem.line).filter((line): line is number => line !== null)), [problems])
  const chosenRepo = github.repos.find((item) => item.full_name === repo) ?? null

  const { setGhost } = ctx
  const services = useMemo(() => (result?.valid ? result.services.map((service) => service.name) : []), [result])
  const servicesKey = services.join(",")
  useEffect(() => {
    setGhost(created ? null : { name: name.trim() || "stack", kind: "app", meta: services.length ? `Compose · ${plural(services.length, "service")}` : "Compose stack", services: servicesKey ? servicesKey.split(",") : undefined, status: "Not deployed yet" })
  }, [setGhost, created, name, services.length, servicesKey])
  useEffect(() => () => setGhost(null), [setGhost])

  // A repository's file can't be checked before the deploy reads it; its path can be.
  const trimmedPath = path.trim()
  const pathProblem = repoPathProblem(trimmedPath)
  // Values used only in `environment` are stored as secrets; any other use (an image tag) needs a plain variable.
  // Secret unless the file certainly uses it outside environment (an image tag, a port), where the server refuses
  // secrets.
  const plainUse = useMemo(() => composePlainNames(text), [text])
  const dotenvFor = () => {
    const set = unset.filter((variable) => values[variable]?.trim())
    return splitVariables(set.map((variable) => `${variable}=${quote(values[variable]!)}`).join("\n"), set.filter((variable) => !plainUse.has(variable)))
  }
  const varsEditable = flow.state.refusedVariables !== null
  // Resume checks what Deploy checks: every required value set, and a refused set changed.
  const resumeBlocked =
    flow.state.failed === "variables" && blank.length
      ? `Set ${blank.join(", ")} to resume.`
      : varsEditable && variablesKey(dotenvFor()) === flow.state.refusedVariables
        ? "Correct the values to resume."
        : null

  const summary = deploySummary(name.trim(), ctx, `then starts ${services.length ? plural(services.length, "service") : "its services"}`)
  const label = summary.label === "Deploy" && services.length ? `Deploy ${plural(services.length, "service")}` : summary.label
  const blocked = !ctx.can.create
    ? `You can’t add resources to ${environment.name}.`
    : !name.trim()
      ? "Give it a name to deploy."
      : from === "repository"
        ? !(chosenRepo || /^(https?:\/\/|ssh:\/\/|[\w.-]+@)/.test(url.trim()))
          ? "Choose the repository with the compose file."
          : pathProblem
            ? pathProblem
            : null
        : !text.trim()
          ? "Paste a compose file to deploy."
          : !check || check.status === "checking"
            ? "Checking the file…"
            : check.status === "failed"
              ? `Couldn’t check the file: ${check.error}`
              : !check.result.valid
                ? `${plural(check.result.errors.length, "problem")} in the file.`
                : blank.length
                  ? `Set ${blank.join(", ")} to deploy.`
                  : null

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (flow.state.phase === "running") return
    if (flow.state.phase === "failed" && flow.state.bound) {
      if (resumeBlocked) return
      const done = await flow.resume(flow.state.failed === "variables" ? { variables: dotenvFor() } : {})
      if (done) ctx.finish(done.bound, done.outcome)
      return
    }
    if (blocked) return
    const repository = chosenRepo
      ? { type: "github" as const, installation_id: chosenRepo.installationId, repository: chosenRepo.full_name, ref: branch.trim() || chosenRepo.default_branch }
      : { type: "git" as const, url: url.trim(), ref: branch.trim() || "main" }
    const source: ResourceSource = from === "paste" ? { type: "compose", inline: text } : { type: "compose", repository, path: path.trim() || null }
    const finalName = name.trim()
    const done = await flow.start({
      orgId: ctx.project.org_id,
      environmentId: environment.id,
      environmentName: environment.name,
      name: finalName,
      variables: dotenvFor(),
      deploy: ctx.can.deploy,
      create: () => api.post<Resource>(`/environments/${environment.id}/resources`, { kind: "app", name: finalName, slug: null, spec: { source } }),
    })
    if (done) ctx.finish(done.bound, done.outcome)
  }

  const goToLine = (line: number) => {
    const area = editor.current
    if (!area) return
    const lines = text.split("\n")
    const start = lines.slice(0, line - 1).reduce((sum, item) => sum + item.length + 1, 0)
    area.focus()
    area.setSelectionRange(start, start + (lines[line - 1]?.length ?? 0))
  }

  return (
    <form className={styles.form} data-add-form="" noValidate onSubmit={submit}>
      <div className={styles.formScroll} {...readOnlyScroll(created && !varsEditable)}>
        <div className={styles.formBody}>
        <fieldset className={styles.group} disabled={created}>
        <legend className="visually-hidden">Deploy a Docker Compose stack</legend>
        <StepHead name={name} onName={(value) => form.setFieldValue("name", value)} nameError={errorAt(flow.state.fieldErrors, "name") ?? errorAt(flow.state.fieldErrors, "slug")} placeholder="analytics">
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>
        <div className={styles.composeBar}>
          <Segmented
            aria-label="Compose file from"
            value={from}
            onValueChange={(next: string | null) => next && form.setFieldValue("from", next as "paste" | "repository")}
            options={[
              { value: "paste", label: "Paste" },
              { value: "repository", label: "From a repository" },
            ]}
          />
          <span className={styles.quiet}>{from === "paste" ? "Checked as you type" : "Checked when the deploy starts"}</span>
        </div>
        {from === "paste" ? (
          <>
            <ComposeEditor value={text} onChange={(value) => form.setFieldValue("inline", value)} marked={marked} editorRef={editor} />
            <div id="compose-result" className={styles.composeResult} aria-live="polite">
              {!check ? null : check.status === "checking" ? (
                <p className={styles.quiet}>Checking…</p>
              ) : check.status === "failed" ? (
                <p className={styles.dangerText}>Couldn’t check the file: {check.error}</p>
              ) : !check.result.valid ? (
                <>
                  <p className={styles.resultLine}>
                    <StatusDot tone="danger" />
                    <strong>{plural(problems.length, "problem")}</strong>
                    <span className={styles.quiet}>Fix them to deploy.</span>
                  </p>
                  <ul className={styles.problems} aria-label="Problems in the compose file">
                    {problems.map((problem) => (
                      <li key={`${problem.field}-${problem.code}-${problem.message}`}>
                        {problem.line ? (
                          <button type="button" className={`link ${styles.lineLink} mono`} onClick={() => goToLine(problem.line!)}>
                            line {problem.line}
                          </button>
                        ) : (
                          <CircleAlert aria-hidden="true" className={styles.lineIcon} />
                        )}
                        <span className={styles.problemMessage}>{problemLine(problem)}</span>
                      </li>
                    ))}
                  </ul>
                </>
              ) : (
                <p className={styles.resultLine}>
                  <StatusDot tone="success" />
                  <strong>The file is valid</strong>
                  <span className={styles.quiet}>
                    {plural(check.result.services.length, "service")}
                    {check.result.volumes.length ? `, ${plural(check.result.volumes.length, "storage volume")}` : ""}, in start order
                  </span>
                </p>
              )}
            </div>
            {result?.valid && result.services.length ? (
              <DataTable<ComposeService>
                label="Services in start order"
                dense
                rows={result.services}
                rowKey={(row) => row.name}
                columns={[
                  { key: "name", header: "Service", cell: (row) => row.name },
                  { key: "image", header: "Image", cell: (row) => (row.build ? "Built from the repository" : (row.image ?? "—")), mono: true, muted: true },
                  { key: "ports", header: "Ports", cell: (row) => row.ports.join(", ") || "none", mono: true },
                  { key: "after", header: "Starts after", cell: (row) => row.depends_on.join(", ") || "—", muted: true },
                ]}
              />
            ) : null}
          </>
        ) : (
          <div className={styles.repoPick}>
            {github.connected ? (
              <form.AppField
                name="repository"
                listeners={{
                  onChange: ({ value }) => {
                    const found = github.repos.find((item) => item.full_name === value)
                    if (found) form.setFieldValue("ref", found.default_branch)
                  },
                }}
              >
                {(field) => (
                  <field.Box label="Repository">
                    <SelectInput
                      value={field.state.value}
                      placeholder={github.reposLoading ? "Loading repositories…" : "Choose a repository…"}
                      onValueChange={(next) => field.handleChange(next)}
                      options={github.repos.map((item) => ({ value: item.full_name, label: item.full_name }))}
                    />
                  </field.Box>
                )}
              </form.AppField>
            ) : (
              <form.AppField name="url">
                {(field) => (
                  <field.Text
                    label="Repository URL"
                    description="An HTTPS address, or SSH with a deploy key you add after creating it."
                    mono
                    placeholder="https://git.example.com/acme/stack.git"
                    spellCheck={false}
                    autoCapitalize="off"
                    name="repository-url"
                  />
                )}
              </form.AppField>
            )}
            <div className={styles.pair}>
              <form.AppField name="ref">{(field) => <field.Text label="Branch" mono spellCheck={false} autoCapitalize="off" name="branch" />}</form.AppField>
              <form.AppField name="path">
                {(field) => (
                  <field.Text
                    label="Path in the repository"
                    description="Leave empty to use the first of compose.yaml, compose.yml or docker-compose.yml that exists."
                    error={pathProblem ?? errorAt(flow.state.fieldErrors, "source/path")}
                    mono
                    placeholder="deploy/compose.yaml"
                    spellCheck={false}
                    autoCapitalize="off"
                    name="compose-path"
                  />
                )}
              </form.AppField>
            </div>
            {Object.keys(flow.state.fieldErrors).length ? (
              <ul className={styles.problems} aria-label="Problems the server found">
                {Object.entries(flow.state.fieldErrors).map(([field, message]) => (
                  <li key={field}>
                    <CircleAlert aria-hidden="true" className={styles.lineIcon} />
                    <span className={styles.problemMessage}>{problemLine({ field, code: "", message })}</span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        )}
        </fieldset>
        {from === "paste" && unset.length ? (
          <fieldset className={styles.group} disabled={created && !varsEditable}>
            <div className={styles.unset}>
                <p className={styles.warnText}>
                  <TriangleAlert aria-hidden="true" />
                  <span>
                    The file uses {plural(unset.length, "variable")} that {unset.length === 1 ? "has" : "have"} no value yet.{" "}
                    {required.length ? `Set each one to deploy (${blank.length} of ${required.length} still empty). ` : ""}Values a service only receives are stored as secrets. Values used elsewhere in the file, like an image tag or a port, are stored as plain variables.
                  </span>
                </p>
                {unset.map((variable) => (
                  <div key={variable} className={styles.unsetRow}>
                    <FormField
                      label={variable}
                      description={`${defaults.has(variable) ? "Optional, because the file has a default. " : ""}${plainUse.has(variable) ? "Stored as a plain variable, because the file uses it outside a service’s environment section." : "Stored as a secret."}`}
                    >
                      <TextInput type="password" value={values[variable] ?? ""} onValueChange={(value: string) => form.setFieldValue("values", (current) => ({ ...current, [variable]: value }))} placeholder={defaults.has(variable) ? "default from the file" : "required"} autoComplete="new-password" />
                    </FormField>
                  </div>
                ))}
              </div>
          </fieldset>
        ) : null}
        </div>
      </div>
      <FlowFooter
        flow={flow.state}
        action={{ label, blocked, summary: summary.summary }}
        more={ctx.more(
          { kind: "app", source: from === "paste" ? "compose" : chosenRepo ? "github-compose" : "compose-repository", name: name.trim(), installation: chosenRepo?.installationId, repository: chosenRepo?.full_name, url: chosenRepo ? null : url.trim(), ref: branch.trim(), path: path.trim() },
          { stash: { inline: from === "paste" ? text : null }, note: Object.values(values).some((value) => value.trim()) ? "The values for the file’s variables don’t carry over. Add them under Settings → Variables after creating." : null },
        )}
        environment={environment.name}
        resumeBlocked={resumeBlocked}
      />
    </form>
  )
}
