"use client"

import { KeyRound } from "lucide-react"
import { Button } from "@/components/ui/button"
import { api } from "@/lib/api"
import type { ProviderKind, PublicProvider } from "@/lib/api/types"
import { BarTrail } from "./auth-controls"
import styles from "./auth.module.css"

function GitHubMark() {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false" className={styles.githubMark}>
      <path
        fill="currentColor"
        d="M8 1.5a6.5 6.5 0 0 0-2.06 12.67c.33.06.44-.14.44-.31v-1.1c-1.81.39-2.19-.87-2.19-.87-.3-.75-.72-.95-.72-.95-.59-.4.04-.4.04-.4.65.05 1 .67 1 .67.58 1 1.52.71 1.89.54.06-.42.23-.71.41-.87-1.44-.17-2.96-.72-2.96-3.21 0-.71.25-1.29.67-1.74-.07-.17-.29-.83.06-1.72 0 0 .55-.18 1.79.67a6.2 6.2 0 0 1 3.26 0c1.24-.85 1.79-.67 1.79-.67.35.89.13 1.55.06 1.72.42.45.67 1.03.67 1.74 0 2.5-1.52 3.04-2.97 3.2.24.2.44.6.44 1.2v1.79c0 .17.11.38.45.31A6.5 6.5 0 0 0 8 1.5Z"
      />
    </svg>
  )
}

export const providerKindLabels: Record<ProviderKind, string> = {
  github: "GitHub",
  google: "Google",
  gitlab: "GitLab",
  microsoft: "Microsoft",
  discord: "Discord",
  oidc: "OpenID Connect",
}

export function ProviderIcon({ kind }: { kind: ProviderKind }) {
  return kind === "github" ? <GitHubMark /> : <KeyRound aria-hidden="true" />
}

// Starts an OAuth/OIDC redirect. The provider sends the browser back through the API's callback.
export async function startOAuth(
  slug: string,
  body: { mode: "login" | "link"; return_to: string; invite_token?: string | null; current_password?: string; totp_code?: string },
) {
  const { authorize_url } = await api.post<{ authorize_url: string }>(`/auth/oauth/${encodeURIComponent(slug)}/start`, body)
  window.location.assign(authorize_url)
  // Keep the button pending while the browser leaves.
  await new Promise(() => {})
}

export function ProviderButton({ provider, onStart }: { provider: PublicProvider; onStart: () => Promise<void> }) {
  return (
    <Button size="lg" block className={styles.alt} onClick={onStart} pendingAnnouncement="Opening the provider">
      <ProviderIcon kind={provider.kind} />
      Continue with {provider.name}
      {provider.kind === "oidc" ? <span className={styles.hint}>OIDC</span> : null}
      <BarTrail />
    </Button>
  )
}
