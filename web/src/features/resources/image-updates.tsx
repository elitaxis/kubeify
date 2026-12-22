"use client"

import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { FormField, NumberField, SwitchField } from "@/components/ui/forms"
import { strategySentence } from "@/components/ui/rollout-progress"
import { SaveBar } from "@/components/ui/save-bar"
import { Section } from "@/components/ui/section"
import { Status, type Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { startSave, type Save } from "@/components/ui/save-result"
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
  update_found: "New version found",
  waiting: "Waiting to deploy",
  skipped: "Skipped",
  not_eligible: "Nothing to watch",
  error: "Check failed",
}

function shortSha(digest: string | null | undefined): string {
  if (!digest) return "—"
  return digest.startsWith("sha256:") ? `sha256:${digest.slice(7, 19)}` : digest
}

// Settings, Automatic updates: how deploys replace running copies, and (for pulled images) image updates: watch
// the tag for a new digest and deploy it through the normal deploy pipeline.
export function UpdatesSection({ canEdit, kubernetes }: { canEdit: boolean; kubernetes: boolean }) {
  const { resource } = useResource()
  const strategy = kubernetes ? null : strategySentence(dockerStrategy(resource))
  const watches = watchesImages(resource)
  if (!watches && !strategy) return null
  return (
    <Section id="updates" title="How updates happen" description={strategy ?? "Updates follow the strategy set under Cluster options."} layout="aside" level={3} hideTitle>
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
  if (state.error) return <LoadError error={state.error} onRetry={() => state.reload()} what="automatic updates" />
  const data = state.data
  if (!data) return <p className={styles.muted}>Loading automatic updates…</p>
  const minutes = interval ?? data.interval_minutes
  const editable = canEdit && canDeploy

  // The form saves how often to check and passes its own save; the switch turns the updates on or off.
  const save = async (enabled: boolean, intervalMinutes: number, attempt?: Save) => {
    setPending("save")
    try {
      const next = await api.put<ImageUpdates>(key, { enabled, interval_minutes: intervalMinutes })
      setCached(key, next)
      setIntervalMinutes(null)
      if (attempt) attempt.saved()
      else announce(enabled ? "Automatic image updates on" : "Automatic image updates off")
    } catch (caught) {
      if (attempt) attempt.failed(errorMessage(caught))
      else notify.error("Couldn’t save automatic updates", { description: errorMessage(caught) })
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
        label="Deploy new versions of the image automatically"
        description={
          data.eligible
            ? "Kubeify checks the image’s version tag and deploys a change like any other deploy: deploy freezes, approvals and automatic rollback all apply. Images that name an exact version (digest) never change."
            : (data.ineligible_reason ?? "Nothing to watch yet.")
        }
        checked={data.enabled}
        disabled={!editable || pending !== null || (!data.eligible && !data.enabled)}
        onCheckedChange={(checked: boolean) => void save(checked, minutes)}
      />
      {data.enabled || data.eligible ? (
        <form
          onSubmit={(event) => {
            event.preventDefault()
            void save(data.enabled, minutes, startSave(event))
          }}
        >
          <div className={styles.form}>
            <FormField label="Check every" description="From 5 minutes to 7 days." disabled={!editable}>
              <NumberField unit="minutes" value={minutes} onValueChange={(value: number | null) => setIntervalMinutes(value)} min={5} max={10080} step={5} format={{ useGrouping: false }} disabled={!editable} />
            </FormField>
            <SaveBar canEdit={editable} dirty={interval !== null && interval !== data.interval_minutes} pending={pending === "save"} onDiscard={() => setIntervalMinutes(null)} />
          </div>
        </form>
      ) : null}
      {data.eligible || data.last_checked_at ? <DetailList items={items} /> : null}
      {canDeploy && data.eligible ? (
        <div className={styles.formActions}>
          <Button
            variant="ghost"
            disabled={pending !== null}
            pending={pending === "check"}
            onClick={async () => {
              setPending("check")
              try {
                const next = await api.post<ImageUpdates>(`${key}/check`)
                setCached(key, next)
              } catch (caught) {
                notify.error("Couldn’t check the image registry", { description: errorMessage(caught) })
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
