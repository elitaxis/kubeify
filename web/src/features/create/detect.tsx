"use client"

import { CircleAlert, Info, RefreshCw } from "lucide-react"
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { SkeletonLines } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { DetectSourceResponse, ResourceSource } from "@/lib/api/types"
import styles from "./create.module.css"

export interface DetectInput {
  environmentId: string
  source: ResourceSource
  resourceId?: string | null
  // The server the Server fold picked (where the resource will run): a hint, as for the build, which uses a build
  // server first and falls back to it. Empty lets Kubeify choose.
  appServerId?: string | null
}

export type Detection =
  | { status: "detecting" }
  | { status: "done"; result: DetectSourceResponse }
  | { status: "failed"; error: string }

interface Answer {
  key: string
  detection: Exclude<Detection, { status: "detecting" }>
}

// Detection for the current inputs (repository, branch, root, builder, server, environment). Every change asks
// again after a short pause. Only the answer to the latest request counts: a change clears the shown answer, and
// answers to earlier requests (main → dev → main before the new answer) are dropped.
export function useDetection(input: DetectInput | null, delay = 450): { key: string | null; detection: Detection | null; retry: () => void } {
  const key = input ? JSON.stringify(input) : null
  const [answer, setAnswer] = useState<Answer | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [seen, setSeen] = useState({ key, attempt })
  if (seen.key !== key || seen.attempt !== attempt) {
    setSeen({ key, attempt })
    setAnswer(null)
  }
  const generation = useRef(0)

  useEffect(() => {
    if (!key) return
    const mine = ++generation.current
    const body = JSON.parse(key) as DetectInput
    const controller = new AbortController()
    const timer = window.setTimeout(async () => {
      try {
        const result = await api.post<DetectSourceResponse>(
          `/environments/${body.environmentId}/source/detect`,
          { source: body.source, ...(body.resourceId ? { resource_id: body.resourceId } : {}), ...(body.appServerId ? { app_server_id: body.appServerId } : {}) },
          { signal: controller.signal },
        )
        if (generation.current === mine) setAnswer({ key, detection: { status: "done", result } })
      } catch (caught) {
        if (controller.signal.aborted || generation.current !== mine) return
        setAnswer({ key, detection: { status: "failed", error: errorMessage(caught) } })
      }
    }, delay)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [key, delay, attempt])

  const retry = useCallback(() => setAttempt((value) => value + 1), [])

  if (!key) return { key, detection: null, retry }
  return { key, detection: answer && answer.key === key ? answer.detection : { status: "detecting" }, retry }
}

// Why Deploy can't run yet, or null when detection for these exact inputs settled without a problem.
export function detectionBlock(detection: Detection | null, what: string): string | null {
  if (!detection) return null
  if (detection.status === "detecting") return `Detecting how ${what} builds…`
  if (detection.status === "failed") return `Couldn’t detect how ${what} builds. Detect again, or use More options.`
  const { result } = detection
  const problem = result.problems[0]
  if (problem) return `${problem.message} Fix it above to deploy.`
  if (!result.builder) return "Nothing to build. Fix it above to deploy."
  return null
}

function title(text: string | null | undefined): string | null {
  if (!text) return null
  return text.charAt(0).toUpperCase() + text.slice(1)
}

const frameworks: Record<string, string> = { next: "Next.js", nuxt: "Nuxt", remix: "Remix", astro: "Astro", vite: "Vite", django: "Django", rails: "Rails", laravel: "Laravel", fastapi: "FastAPI", flask: "Flask", express: "Express", sveltekit: "SvelteKit" }
const languages: Record<string, string> = { node: "Node", python: "Python", go: "Go", rust: "Rust", ruby: "Ruby", php: "PHP", java: "Java", deno: "Deno", bun: "Bun", elixir: "Elixir", staticfile: "Static files" }

// "Next.js · Node 22 · pnpm": what Railpack found, in the words people use.
export function railpackFacts(railpack: NonNullable<DetectSourceResponse["railpack"]>): string[] {
  const provider = railpack.providers[0]
  const major = railpack.language_version?.split(".")[0]
  return [
    railpack.framework ? (frameworks[railpack.framework] ?? title(railpack.framework)) : null,
    provider ? `${languages[provider] ?? title(provider)}${major ? ` ${major}` : ""}` : null,
    railpack.package_manager,
  ].filter((item): item is string => Boolean(item))
}

function Row({ term, value, note }: { term: string; value: ReactNode; note?: ReactNode }) {
  return (
    <div className={styles.detectRow}>
      <dt>{term}</dt>
      <dd className="mono">{value}</dd>
      {note ? <dd className={styles.detectNote}>{note}</dd> : null}
    </div>
  )
}

// What a build of these inputs would do, from source/detect: Railpack's findings, the Dockerfile, or the
// problems with what to do about them. `fix` renders under a problem (the root directory field).
export function DetectCard({
  detection,
  branch,
  onRetry,
  fix,
  heading = "Build",
}: {
  detection: Detection | null
  branch: string
  onRetry: () => void
  fix?: ReactNode
  heading?: string
}) {
  const done = detection?.status === "done" ? detection.result : null
  const warnings = done && done.builder && done.problems.length === 0 ? done.warnings : []
  return (
    <section className={styles.detect} aria-labelledby="detect-heading" aria-busy={detection?.status === "detecting" || undefined}>
      <div className={styles.detectHead}>
        <h3 id="detect-heading">{heading}</h3>
        <span className={styles.quiet} aria-live="polite">
          {!detection ? "" : detection.status === "detecting" ? `Detecting on ${branch || "the default branch"}…` : done?.commit ? <>detected on {branch} at <span className="mono">{done.commit.slice(0, 7)}</span></> : `detected on ${branch}`}
        </span>
      </div>
      {!detection ? null : detection.status === "detecting" ? (
        <div className={styles.detectBox}>
          <SkeletonLines lines={3} label="Detecting how it builds…" />
        </div>
      ) : detection.status === "failed" ? (
        <div className={styles.detectBox} data-tone="danger" role="alert">
          <p className={styles.problemTitle}>
            <CircleAlert aria-hidden="true" />
            Couldn’t run detection
          </p>
          <p className={styles.problemText}>{detection.error}</p>
          <div className={styles.problemActions}>
            <Button onClick={onRetry}>
              <RefreshCw aria-hidden="true" />
              Detect again
            </Button>
          </div>
        </div>
      ) : done && (done.problems.length > 0 || !done.builder) ? (
        <div className={styles.detectBox} data-tone="danger" role="alert">
          {(done.problems.length ? done.problems : [{ code: "nothing_to_build", message: "Nothing to build.", hint: "Set the root directory to the folder with the app." }]).map((problem) => (
            <div key={problem.code} className={styles.problem} data-code={problem.code}>
              <p className={styles.problemTitle}>
                <CircleAlert aria-hidden="true" />
                {problem.message}
              </p>
              <p className={styles.problemText}>{problem.hint}</p>
            </div>
          ))}
          {fix}
          <div className={styles.problemActions}>
            <Button onClick={onRetry}>
              <RefreshCw aria-hidden="true" />
              Detect again
            </Button>
          </div>
        </div>
      ) : done?.builder === "railpack" ? (
        <div className={styles.detectBox}>
          <p className={styles.detectLead}>
            <span className={styles.builderTag}>Railpack</span>
            {done.railpack ? railpackFacts(done.railpack).map((fact) => <span key={fact} className={styles.fact}>{fact}</span>) : null}
          </p>
          <p className={styles.detectText}>
            {done.requested_builder === "railpack" ? "Railpack builds it, as chosen." : "No Dockerfile in the repository, so Railpack builds it. Nothing to configure."}
          </p>
          <dl className={styles.detectRows}>
            <Row term="Build" value={done.railpack?.build_command ?? "none"} note={done.railpack?.build_command ? "detected" : undefined} />
            <Row term="Start" value={done.railpack?.start_command ?? "from the image"} note={done.railpack?.start_command ? "detected" : undefined} />
            <Row term="Port" value="$PORT" note="Kubeify sets it and routes to it" />
          </dl>
        </div>
      ) : done ? (
        <div className={styles.detectBox}>
          <p className={styles.detectLead}>
            <span className={styles.builderTag}>Dockerfile</span>
            <span className="mono">{done.dockerfile_path ? `./${done.dockerfile_path.replace(/^\.\//, "")}` : "Dockerfile"}</span>
          </p>
          <p className={styles.detectText}>Built as written, with BuildKit and a layer cache.</p>
          {done.port ? (
            <dl className={styles.detectRows}>
              <Row term="Port" value={done.port} note="from EXPOSE" />
            </dl>
          ) : null}
        </div>
      ) : null}
      {warnings.length ? (
        // It builds, but not quite as asked (commands only Railpack uses, build variables it left out): a quiet note.
        <ul className={styles.detectWarnings} aria-label="Notes from detection">
          {warnings.map((warning) => (
            <li key={warning.code} data-code={warning.code}>
              <Info aria-hidden="true" />
              <span>
                {warning.message} <span className={styles.quiet}>{warning.hint}</span>
              </span>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  )
}
