import { useEffect, useState } from "react"
import { DataTable } from "@/components/ui/data-table"
import { Disclosure } from "@/components/ui/disclosure"
import { FormField, Segmented, TextInput, CodeEditor } from "@/components/ui/forms"
import { Status } from "@/components/ui/status"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Builder, ComposeService, ComposeValidation, ResourceSource } from "@/lib/api/types"
import { GithubRepositoryPicker, type GithubSourceValue } from "@/features/github/github-source"
import { ImageTagField } from "./image-tag-field"
import { problemLine } from "./compose-problems"
import { errorAt, type FieldErrors } from "./spec-fields"
import styles from "./resources.module.css"

export type SourceType = "image" | "dockerfile" | "compose" | "github"

const sourceHelp: Record<SourceType, string> = {
  image: "Run one ready-made app using its Docker image, such as wordpress:latest.",
  dockerfile: "For code hosted elsewhere, paste the Git URL from a service such as GitLab or Bitbucket.",
  compose: "Run several apps together using a Docker Compose file.",
  github: "Choose a website or app from your connected GitHub account.",
}

export interface SourceDraft {
  type: SourceType
  image: string
  imageUpdates: boolean | null
  url: string
  ref: string
  dockerfile: string
  context: string
  buildArgs: string
  target: string
  composeFrom: "inline" | "repository"
  composePath: string
  composeInline: string
  // GitHub App sources build with a Dockerfile or a compose file from the repository.
  githubBuild: "dockerfile" | "compose"
  github: GithubSourceValue
  // How a repository is built. Null keeps a stored source's omitted builder omitted (it means Dockerfile), so
  // saving an older resource doesn't change its configuration.
  builder: Builder | null
  buildCommand: string
  startCommand: string
}

export const emptySource: SourceDraft = {
  type: "image",
  image: "",
  imageUpdates: null,
  url: "",
  ref: "main",
  dockerfile: "Dockerfile",
  context: ".",
  buildArgs: "",
  target: "",
  composeFrom: "inline",
  composePath: "",
  composeInline: "",
  githubBuild: "dockerfile",
  github: { installationId: "", repository: "", ref: "main", autoDeploy: true },
  builder: "auto",
  buildCommand: "",
  startCommand: "",
}

function buildFields(source: { builder?: Builder | null; build_command?: string | null; start_command?: string | null }) {
  return { builder: source.builder ?? null, buildCommand: source.build_command ?? "", startCommand: source.start_command ?? "" }
}

export function draftFromSource(source: ResourceSource | null | undefined): SourceDraft {
  if (!source) return emptySource
  if (source.type === "image") return { ...emptySource, type: "image", image: source.image }
  if ((source.type === "dockerfile" || source.type === "compose") && source.repository?.type === "github") {
    const repo = source.repository
    const github = { installationId: repo.installation_id, repository: repo.repository, ref: repo.ref ?? "main", autoDeploy: repo.auto_deploy ?? true }
    if (source.type === "compose") return { ...emptySource, type: "github", githubBuild: "compose", composeFrom: "repository", composePath: source.path ?? "", github }
    return {
      ...emptySource,
      ...buildFields(source),
      type: "github",
      githubBuild: "dockerfile",
      github,
      dockerfile: source.dockerfile ?? "Dockerfile",
      context: source.context ?? ".",
      target: source.target ?? "",
      buildArgs: Object.entries(source.build_args ?? {})
        .map(([key, value]) => `${key}=${value}`)
        .join("\n"),
    }
  }
  if (source.type === "compose") {
    const repo = source.repository?.type === "git" ? source.repository : null
    return {
      ...emptySource,
      type: "compose",
      composeFrom: source.inline ? "inline" : "repository",
      composeInline: source.inline ?? "",
      composePath: source.path ?? "",
      url: repo?.url ?? "",
      ref: repo?.ref ?? "main",
    }
  }
  const repo = source.type === "git" ? { url: source.url, ref: source.ref } : source.repository.type === "git" ? source.repository : { url: "", ref: "main" }
  return {
    ...emptySource,
    ...buildFields(source),
    type: "dockerfile",
    url: repo.url,
    ref: repo.ref ?? "main",
    dockerfile: source.dockerfile ?? "Dockerfile",
    context: source.context ?? ".",
    target: source.target ?? "",
    buildArgs: Object.entries(source.build_args ?? {})
      .map(([key, value]) => `${key}=${value}`)
      .join("\n"),
  }
}

function parseArgs(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split("\n")) {
    const at = line.indexOf("=")
    if (at > 0) out[line.slice(0, at).trim()] = line.slice(at + 1)
  }
  return out
}

// The builder and Railpack's commands, only as set: commands apply to Railpack builds only.
function builderOf(draft: SourceDraft) {
  if (!draft.builder) return {}
  const railpack = draft.builder !== "dockerfile"
  return {
    builder: draft.builder,
    ...(railpack && draft.buildCommand.trim() ? { build_command: draft.buildCommand.trim() } : {}),
    ...(railpack && draft.startCommand.trim() ? { start_command: draft.startCommand.trim() } : {}),
  }
}

export function sourceFromDraft(draft: SourceDraft): ResourceSource {
  if (draft.type === "github") {
    const repository = {
      type: "github" as const,
      installation_id: draft.github.installationId,
      repository: draft.github.repository.trim(),
      ref: draft.github.ref.trim() || "main",
      auto_deploy: draft.github.autoDeploy,
    }
    if (draft.githubBuild === "compose") return { type: "compose", repository, path: draft.composePath.trim() || null }
    return {
      type: "dockerfile",
      repository,
      dockerfile: draft.dockerfile.trim() || "Dockerfile",
      context: draft.context.trim() || ".",
      target: draft.target.trim() || null,
      build_args: parseArgs(draft.buildArgs),
      ...builderOf(draft),
    }
  }
  const repository = { type: "git" as const, url: draft.url.trim(), ref: draft.ref.trim() || "main" }
  if (draft.type === "image") return { type: "image", image: draft.image.trim() }
  if (draft.type === "compose") {
    return draft.composeFrom === "inline"
      ? { type: "compose", inline: draft.composeInline }
      : { type: "compose", repository, path: draft.composePath.trim() || null }
  }
  return {
    type: "dockerfile",
    repository,
    dockerfile: draft.dockerfile.trim() || "Dockerfile",
    context: draft.context.trim() || ".",
    target: draft.target.trim() || null,
    build_args: parseArgs(draft.buildArgs),
    ...builderOf(draft),
  }
}

export function SourceEditor({
  value,
  onChange,
  errors = {},
  environmentId,
  lockType = false,
  canWatch,
  watching = false,
}: {
  value: SourceDraft
  onChange: (next: SourceDraft) => void
  errors?: FieldErrors
  environmentId: string
  lockType?: boolean
  canWatch: boolean
  watching?: boolean
}) {
  const set = (patch: Partial<SourceDraft>) => onChange({ ...value, ...patch })
  // Folded away unless something in it is set when the form opens, or is wrong.
  const [setAtStart] = useState(() => value.dockerfile !== "Dockerfile" || value.context !== "." || Boolean(value.target || value.buildArgs.trim()))
  const dockerfileWrong = ["dockerfile", "context", "target", "build_args"].some((field) => errorAt(errors, `source/${field}`))
  const repoErrors = (field: string) => errorAt(errors, `source/repository/${field}`) ?? errorAt(errors, `source/${field}`)
  return (
    <div className={styles.form}>
      {lockType ? null : (
        <div className={styles.keyBox}>
          <Segmented
            aria-label="Source"
            value={value.type}
            onValueChange={(next) => set({ type: next as SourceType })}
            options={[
              { value: "image", label: "Image" },
              { value: "dockerfile", label: "Git repository" },
              { value: "compose", label: "Compose file" },
              { value: "github", label: "GitHub" },
            ]}
          />
          <p className={styles.note}>{sourceHelp[value.type]}</p>
        </div>
      )}
      {value.type === "github" ? (
        <>
          <GithubRepositoryPicker value={value.github} onChange={(patch) => set({ github: { ...value.github, ...patch } })} errorAt={repoErrors} />
          <FormField label="The repository has">
            <Segmented
              aria-label="The repository has"
              value={value.githubBuild}
              onValueChange={(next) => set({ githubBuild: next as SourceDraft["githubBuild"] })}
              options={[
                { value: "dockerfile", label: "A Dockerfile" },
                { value: "compose", label: "A Compose file" },
              ]}
            />
          </FormField>
          {value.githubBuild === "compose" ? (
            <FormField label="Compose file path" description="Leave empty to use compose.yaml, compose.yml or docker-compose.yml, whichever exists." error={errorAt(errors, "source/path")}>
              <TextInput mono value={value.composePath} onValueChange={(next: string) => set({ composePath: next })} spellCheck={false} placeholder="deploy/compose.yaml" />
            </FormField>
          ) : null}
        </>
      ) : null}
      {value.type === "image" ? (
        <>
          <FormField label="Image" description="Use a tag such as :latest or add @sha256:… to pin one build." error={errorAt(errors, "source/image") ?? errorAt(errors, "image_updates/enabled")}>
            <TextInput mono value={value.image} onValueChange={(next: string) => set({ image: next })} placeholder="ghcr.io/acme/api:latest" spellCheck={false} autoCapitalize="off" name="image" />
          </FormField>
          <ImageTagField
            image={value.image}
            enabled={canWatch ? (value.imageUpdates ?? watching) : watching}
            disabled={!canWatch}
            onChange={(enabled, image) => set({ image, imageUpdates: enabled === watching ? null : enabled })}
          />
        </>
      ) : null}
      {value.type === "dockerfile" || (value.type === "compose" && value.composeFrom === "repository") ? (
        <div className={styles.formRow}>
          <FormField label="Repository URL" description="An SSH or HTTPS address. You set up access after creating it." error={repoErrors("url")}>
            <TextInput mono value={value.url} onValueChange={(next: string) => set({ url: next })} placeholder="git@git.example.com:acme/api.git" spellCheck={false} autoCapitalize="off" name="repository-url" />
          </FormField>
          <FormField label="Branch, tag or commit" error={repoErrors("ref")}>
            <TextInput mono value={value.ref} onValueChange={(next: string) => set({ ref: next })} spellCheck={false} autoCapitalize="off" name="repository-ref" />
          </FormField>
        </div>
      ) : null}
      {value.type === "dockerfile" || (value.type === "github" && value.githubBuild === "dockerfile") ? (
        <>
          <FormField label="Build method" description="“Choose for me” uses the Dockerfile when the repository has one, otherwise Railpack." error={errorAt(errors, "source/builder")}>
            <Segmented
              aria-label="Build method"
              value={value.builder ?? "dockerfile"}
              onValueChange={(next) => next && set({ builder: next as Builder })}
              options={[
                { value: "auto", label: "Choose for me" },
                { value: "dockerfile", label: "Dockerfile" },
                { value: "railpack", label: "Automatic (Railpack)" },
              ]}
            />
          </FormField>
          {value.builder === "auto" || value.builder === "railpack" ? (
            <div className={styles.formRow}>
              <FormField label="Build command" description="Leave empty to detect it. Used when Railpack builds." error={errorAt(errors, "source/build_command")}>
                <TextInput mono value={value.buildCommand} onValueChange={(next: string) => set({ buildCommand: next })} spellCheck={false} placeholder="pnpm build" name="build-command" />
              </FormField>
              <FormField label="Start command" description="Leave empty to detect it. Used when Railpack builds." error={errorAt(errors, "source/start_command")}>
                <TextInput mono value={value.startCommand} onValueChange={(next: string) => set({ startCommand: next })} spellCheck={false} placeholder="pnpm start" name="start-command" />
              </FormField>
            </div>
          ) : null}
          <Disclosure
            title="Dockerfile and build settings"
            defaultOpen={setAtStart}
            invalid={dockerfileWrong}
          >
            <div className={styles.form}>
              <div className={styles.formRow}>
                <FormField label="Dockerfile" error={errorAt(errors, "source/dockerfile")}>
                  <TextInput mono value={value.dockerfile} onValueChange={(next: string) => set({ dockerfile: next })} spellCheck={false} />
                </FormField>
                <FormField label="Folder to build from" error={errorAt(errors, "source/context")}>
                  <TextInput mono value={value.context} onValueChange={(next: string) => set({ context: next })} spellCheck={false} />
                </FormField>
                <FormField label="Build stage" error={errorAt(errors, "source/target")}>
                  <TextInput mono value={value.target} onValueChange={(next: string) => set({ target: next })} spellCheck={false} placeholder="Last stage" />
                </FormField>
              </div>
              <FormField label="Build settings" description="One NAME=value per line. Put secrets in variables that are available during the build instead." error={errorAt(errors, "source/build_args")}>
                <CodeEditor rows={3} value={value.buildArgs} onChange={(event) => set({ buildArgs: event.target.value })} spellCheck={false} name="build-args" />
              </FormField>
            </div>
          </Disclosure>
        </>
      ) : null}
      {value.type === "compose" ? (
        <>
          <FormField label="Where the file is">
            <Segmented
              aria-label="Compose file from"
              value={value.composeFrom}
              onValueChange={(next) => set({ composeFrom: next as SourceDraft["composeFrom"] })}
              options={[
                { value: "inline", label: "Paste it here" },
                { value: "repository", label: "In the repository" },
              ]}
            />
          </FormField>
          {value.composeFrom === "repository" ? (
            <FormField label="Compose file path" description="Leave empty to use compose.yaml, compose.yml or docker-compose.yml, whichever exists." error={errorAt(errors, "source/path")}>
              <TextInput mono value={value.composePath} onValueChange={(next: string) => set({ composePath: next })} spellCheck={false} placeholder="deploy/compose.yaml" />
            </FormField>
          ) : (
            <ComposeEditor environmentId={environmentId} value={value.composeInline} onChange={(next) => set({ composeInline: next })} error={errorAt(errors, "source/inline")} />
          )}
        </>
      ) : null}
    </div>
  )
}

// The compose file, checked by the server as you type: errors next to the editor, services as a table.
export function ComposeEditor({ environmentId, value, onChange, error }: { environmentId: string; value: string; onChange: (next: string) => void; error?: string }) {
  const [result, setResult] = useState<ComposeValidation | null>(null)
  const [checking, setChecking] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)

  useEffect(() => {
    if (!value.trim()) return
    let cancelled = false
    const timer = window.setTimeout(async () => {
      setChecking(true)
      try {
        const next = await api.post<ComposeValidation>(`/environments/${environmentId}/compose/validate`, { compose: value, repository: false })
        if (!cancelled) {
          setResult(next)
          setFailure(null)
        }
      } catch (caught) {
        if (!cancelled) setFailure(errorMessage(caught))
      } finally {
        if (!cancelled) setChecking(false)
      }
    }, 500)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [value, environmentId])

  const shown = value.trim() ? result : null
  const invalid = Boolean(shown && !shown.valid)
  return (
    <div className={styles.form}>
      <FormField label="compose.yaml" error={error}>
        <CodeEditor
          rows={14}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          aria-invalid={invalid || undefined}
          aria-describedby="compose-check"
          name="compose"
          placeholder={"services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"80\""}
        />
      </FormField>
      <div id="compose-check" aria-live="polite">
        {!value.trim() ? null : failure ? (
          <p className={styles.danger}>Couldn’t check the file: {failure}</p>
        ) : !shown ? (
          <p className={styles.note}>{checking ? "Checking…" : ""}</p>
        ) : shown.valid ? (
          <Status tone="success" label={`Valid: ${shown.services.length} ${shown.services.length === 1 ? "service" : "services"}`} />
        ) : (
          <>
            <Status tone="danger" label={shown.errors.length === 1 ? "1 problem" : `${shown.errors.length} problems`} />
            <ul className={styles.errors} aria-label="Problems in the compose file">
              {shown.errors.map((problem) => (
                <li key={`${problem.field}-${problem.code}`}>{problemLine(problem)}</li>
              ))}
            </ul>
          </>
        )}
        {shown?.unknown_variables.length ? (
          <p className={styles.warning}>
            Variables used but not set (they are empty): <span className="mono">{shown.unknown_variables.join(", ")}</span>
          </p>
        ) : null}
      </div>
      {shown?.services.length ? (
        <DataTable<ComposeService>
          label="Services in the compose file"
          dense
          rows={shown.services}
          rowKey={(row) => row.name}
          columns={[
            { key: "name", header: "Service", cell: (row) => row.name, mono: true },
            { key: "image", header: "Image", cell: (row) => (row.build ? "Built" : (row.image ?? "—")), mono: true, muted: true },
            { key: "replicas", header: "Copies", cell: (row) => row.replicas, align: "end" },
            { key: "ports", header: "Ports", cell: (row) => row.ports.join(", ") || "—", mono: true, muted: true, hideOnNarrow: true },
            { key: "depends", header: "Depends on", cell: (row) => row.depends_on.join(", ") || "—", muted: true, hideOnNarrow: true },
          ]}
        />
      ) : null}
    </div>
  )
}
