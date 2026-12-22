"use client"

import type { DeployOrigin } from "@/lib/api/types"
import { githubCommitUrl } from "@/features/deploy-controls/model"

export function originFromConfig(config: unknown): DeployOrigin | null {
  if (!config || typeof config !== "object") return null
  const origin = (config as { origin?: unknown }).origin
  if (!origin || typeof origin !== "object") return null
  const value = origin as Partial<DeployOrigin>
  return typeof value.repository === "string" && typeof value.commit === "string" && typeof value.kind === "string" ? (value as DeployOrigin) : null
}

// "PR #12 from feature/login · acme/api@1a2b3c4 · by octocat", the commit linked to GitHub.
export function GithubOrigin({ origin }: { origin: DeployOrigin }) {
  if (origin.kind === "image_update") return <ImageUpdateOrigin origin={origin} />
  const what = origin.kind === "pull_request" ? `PR #${origin.pull_request ?? "?"} from ${origin.branch}${origin.fork ? " (fork)" : ""}` : origin.kind === "push" ? `Push to ${origin.branch}` : "Manual"
  return (
    <span>
      {what} ·{" "}
      <a className="link mono" href={githubCommitUrl(origin.repository, origin.commit, origin.web_url)} target="_blank" rel="noreferrer">
        {origin.repository}@{origin.commit.slice(0, 7)}
        <span className="visually-hidden"> (opens GitHub)</span>
      </a>
      {origin.actor ? ` · by ${origin.actor}` : ""}
    </span>
  )
}

// "PR #12" or "push to main", for compact rows.
// "New digest of ghcr.io/acme/api:stable · sha256:1a2b3c4d5e6f": an image update's tag and what it pointed at.
export function ImageUpdateOrigin({ origin }: { origin: DeployOrigin }) {
  return (
    <span>
      New version of <span className="mono">{imageTag(origin)}</span>
      {origin.digest ? <span className="mono"> · {shortSha(origin.digest)}</span> : null}
    </span>
  )
}

function imageTag(origin: DeployOrigin): string {
  return origin.branch ? `${origin.repository}:${origin.branch}` : origin.repository
}

function shortSha(digest: string): string {
  return digest.startsWith("sha256:") ? `sha256:${digest.slice(7, 19)}` : digest
}

export function originShort(origin: DeployOrigin): string {
  if (origin.kind === "image_update") return `${imageTag(origin)} · ${origin.digest ? shortSha(origin.digest) : "new version"}`
  return origin.kind === "pull_request" ? `PR #${origin.pull_request ?? "?"}` : origin.kind === "push" ? `push to ${origin.branch}` : "manual"
}

// GitHub accounts are recorded as "github:<login>".
export function actorLabel(label: string): string {
  if (label === "system:image-updates") return "Image updates"
  return label.startsWith("github:") ? `${label.slice(7)} (GitHub)` : label
}
