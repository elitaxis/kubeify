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
export function originShort(origin: DeployOrigin): string {
  return origin.kind === "pull_request" ? `PR #${origin.pull_request ?? "?"}` : origin.kind === "push" ? `push to ${origin.branch}` : "manual"
}

// GitHub accounts are recorded as "github:<login>".
export function actorLabel(label: string): string {
  return label.startsWith("github:") ? `${label.slice(7)} (GitHub)` : label
}
