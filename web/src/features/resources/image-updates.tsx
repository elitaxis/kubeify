"use client"

import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { FormField, NumberField, SwitchField } from "@/components/ui/forms"
import { strategySentence } from "@/components/ui/rollout-progress"
import { Section } from "@/components/ui/section"
import { Status, type Tone } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ImageUpdates, Resource } from "@/lib/api/types"
import { setCached, useApi, useNow } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { LoadError } from "@/features/shared/load-error"
import { useResourceLinks } from "./links"
import { useResource } from "./resource-screen"
import styles from "./resources.module.css"

// How a Docker-mode deploy replaces this resource's running replicas (the server decides the same way).
export function dockerStrategy(resource: Pick<Resource, "kind" | "spec">): { strategy: string; reason: string | null } {
  if (resource.kind === "database") return { strategy: "stop_first", reason: "database" }
  if (resource.spec.host_network) return { strategy: "stop_first", reason: "host_network" }
  return { strategy: "rolling", reason: null }
}

// Image updates watch a tag (an image, or compose services that pull one); built images change with their source.
export function watchesImages(resource: Pick<Resource, "kind" | "spec">): boolean {
  if (resource.kind !== "app" && resource.kind !== "service") return false
  return resource.spec.source?.type === "image" || resource.spec.source?.type === "compose"
}

const resultTone: Record<string, Tone> = {
  up_to_date: "success",
  update_found: "progress",
  waiting: "pending",
  skipped: "idle",
  not_eligible: "idle",
  error: "danger",
}

const resultLabel: Record<string, string> = {
  up_to_date: "Up to date",
  update_found: "New digest found",
  waiting: "Waiting to roll out",
  skipped: "Skipped",
  not_eligible: "Nothing to watch",
  error: "Check failed",
}

function shortSha(digest: string | null | undefined): string {
  if (!digest) return "—"
  return digest.startsWith("sha256:") ? `sha256:${digest.slice(7, 19)}` : digest
}

// Settings → Updates: how deploys replace running replicas, and (for pulled images) image updates: watch the
// tag for a new digest and roll it out through the normal deploy pipeline.
export function UpdatesSection({ canEdit, kubernetes }: { canEdit: boolean; kubernetes: boolean }) {
  const { resource } = useResource()
  const strategy = kubernetes ? null : strategySentence(dockerStrategy(resource))
  const watches = watchesImages(resource)
  if (!watches && !strategy) return null
  return (
    <Section id="updates" title="Updates" description={strategy ?? "Rollouts follow the Kubernetes strategy below."} layout="aside">
      {watches ? <ImageUpdatesForm canEdit={canEdit} /> : null}
    </Section>
  )
}

function ImageUpdatesForm({ canEdit }: { canEdit: boolean }) {
  const { resource, perms } = useResource()
  const links = useResourceLinks()
  const key = `/resources/${resource.id}/image-updates`
  const state = useApi<ImageUpdates>(key)
  const now = useNow(30_000)
  const canDeploy = perms.can("deploy:create")
  const [interval, setIntervalMinutes] = useState<number | null>(null)
  const [pending, setPending] = useState<"save" | "check" | null>(null)
  if (state.error) return <LoadError error={state.error} onRetry={() => state.reload()} what="image updates" />
  const data = state.data
  if (!data) return <p className={styles.muted}>Loading image updates…</p>
  const minutes = interval ?? data.interval_minutes
  const editable = canEdit && canDeploy

  const save = async (enabled: boolean, intervalMinutes: number) => {
    setPending("save")
    try {
      const next = await api.put<ImageUpdates>(key, { enabled, interval_minutes: intervalMinutes })
      setCached(key, next)
      setIntervalMinutes(null)
      notify.success(enabled ? "Image updates on" : "Image updates off", {
        description: enabled ? "New digests of the tag roll out like any deploy." : undefined,
      })
    } catch (caught) {
      notify.error("Couldn’t save image updates", { description: errorMessage(caught) })
    } finally {
      setPending(null)
    }
  }

  const items: DetailItem[] = [
    ...data.images.map((image) => ({
      term: image.service ? `Service ${image.service}` : "Watching",
      value: (
        <span className={styles.stackedValue}>
          <span className="mono">{image.image}</span>
          <span className={`mono ${styles.muted}`}>
            running {shortSha(image.current_digest)}
            {image.latest_digest && image.latest_digest !== image.current_digest ? ` · latest ${shortSha(image.latest_digest)}` : ""}
          </span>
        </span>
      ),
    })),
    {
      term: "Last checked",
      value: data.last_checked_at ? (
        <Status
          tone={resultTone[data.last_result ?? ""] ?? "idle"}
          label={resultLabel[data.last_result ?? ""] ?? "Checked"}
          detail={formatRelative(data.last_checked_at, now || undefined)}
        />
      ) : (
        <span className={styles.muted}>Not checked yet</span>
      ),
    },
    ...(data.last_message ? [{ term: "Result", value: <span>{data.last_message}</span> }] : []),
    ...(data.last_deployment_id
      ? [
          {
            term: "Last update",
            value: (
              <Link href={links.deployment(resource.id, data.last_deployment_id)} className="link">
                View deploy
              </Link>
            ),
          },
        ]
      : []),
    ...(data.enabled && data.next_check_at ? [{ term: "Next check", value: <span>{formatRelative(data.next_check_at, now || undefined)}</span> }] : []),
  ]

  return (
    <div className={styles.form}>
      <SwitchField
        label="Roll out new image digests"
        description={
          data.eligible
            ? "Kubeify checks the tag for a new digest and deploys it: freeze windows, approvals, health checks and automatic rollback apply. Never for images pinned by digest."
            : (data.ineligible_reason ?? "Nothing to watch yet.")
        }
        checked={data.enabled}
        disabled={!editable || pending !== null || (!data.eligible && !data.enabled)}
        onCheckedChange={(checked: boolean) => void save(checked, minutes)}
      />
      {data.enabled || data.eligible ? (
        <form
          className={styles.formRow}
          onSubmit={(event) => {
            event.preventDefault()
            void save(data.enabled, minutes)
          }}
        >
          <FormField label="Check every (minutes)" description="5 minutes to 7 days; each check is spread by up to a tenth." disabled={!editable}>
            <NumberField value={minutes} onValueChange={(value: number | null) => setIntervalMinutes(value)} min={5} max={10080} step={5} format={{ useGrouping: false }} disabled={!editable} />
          </FormField>
          {editable && interval !== null && interval !== data.interval_minutes ? (
            <div className={styles.formActions}>
              <Button type="submit" disabled={pending !== null} aria-busy={pending === "save" || undefined}>
                Save
              </Button>
            </div>
          ) : null}
        </form>
      ) : null}
      {data.eligible || data.last_checked_at ? <DetailList items={items} /> : null}
      {canDeploy && data.eligible ? (
        <div className={styles.formActions}>
          <Button
            variant="ghost"
            disabled={pending !== null}
            aria-busy={pending === "check" || undefined}
            onClick={async () => {
              setPending("check")
              try {
                const next = await api.post<ImageUpdates>(`${key}/check`)
                setCached(key, next)
              } catch (caught) {
                notify.error("Couldn’t check the registry", { description: errorMessage(caught) })
              } finally {
                setPending(null)
              }
            }}
          >
            Check now
          </Button>
        </div>
      ) : null}
    </div>
  )
}
