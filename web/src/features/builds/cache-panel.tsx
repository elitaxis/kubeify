"use client"

import { SaveBar } from "@/components/ui/save-bar"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog } from "@/components/ui/dialog"
import { FormField, NumberField, SelectInput } from "@/components/ui/forms"
import { UsageMeter } from "@/components/ui/meter"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { startSave } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { useResource } from "@/features/resources/resource-screen"
import { updateResource } from "@/features/resources/update-resource"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { BuildCacheCleared, BuildCacheList, BuildSettings } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { branches, formatBytes, formatRate } from "./model"
import resourceStyles from "@/features/resources/resources.module.css"
import styles from "./builds.module.css"

const MIB = 1024 * 1024

const locations = [
  { value: "auto", label: "Automatic" },
  { value: "registry", label: "Shared by every build server" },
  { value: "local", label: "On the build server that ran the build" },
]

function clearedText(result: BuildCacheCleared): string {
  const parts = [
    result.local_entries ? plural(result.local_entries, "cache on a build server", "caches on build servers") : null,
    result.registry_entries ? `${plural(result.registry_entries, "shared cache")} (removed from the image registry at its next clean-up)` : null,
  ].filter(Boolean)
  return parts.length ? parts.join(" and ") : "Nothing was cached yet."
}

// The resource's build cache (n87): where it lives, what each branch holds and how often it hits, and clearing a
// branch or all of it. Viewers see it; clearing and changing it need resource:update.
export function BuildCacheSection({ canEdit }: { canEdit: boolean }) {
  const { resource, reload } = useResource()
  const build: BuildSettings = resource.spec.build ?? {}
  const key = `/resources/${resource.id}/build-cache`
  const list = useApi<BuildCacheList>(key)
  const [setting, setSetting] = useState<string>(build.cache_backend ?? "auto")
  const [size, setSize] = useState<number | null>(build.cache_mb ?? 4096)
  const [pending, setPending] = useState(false)
  const [clearing, setClearing] = useState<{ branch: string | null } | null>(null)
  const dirty = setting !== (build.cache_backend ?? "auto") || (size ?? 0) !== (build.cache_mb ?? 4096)
  const save = async (form: HTMLFormElement) => {
    const attempt = startSave(form)
    setPending(true)
    try {
      await updateResource(resource.id, ({ spec }) => {
        const next: BuildSettings = { ...spec.build, cache_mb: size ?? 0, cache_backend: setting as BuildSettings["cache_backend"] }
        if (setting === "auto") delete next.cache_backend
        return { spec: { ...spec, build: next } }
      })
      attempt.saved("The next build uses it.")
      await Promise.all([reload(), invalidate(key)])
    } catch (caught) {
      attempt.failed(errorMessage(caught))
    } finally {
      setPending(false)
    }
  }
  const data = list.data
  const groups = branches(data?.items ?? [])
  const description = !data
    ? undefined
    : data.backend === "none"
      ? "Turned off. Give it a size above 0 to turn it on."
      : data.backend === "registry"
        ? "Shared: every build server starts from it."
        : "Kept on the server that built it, so builds prefer that server."
  return (
    <Section id="build-cache" title="Build cache" description={description} layout="aside">
      {list.error ? (
        <LoadError error={list.error} onRetry={() => void list.reload()} what="the build cache" />
      ) : !data ? (
        <SkeletonLines lines={3} label="Loading the build cache…" />
      ) : (
        <div className={styles.cacheHead}>
          <form
            className={resourceStyles.form}
            onSubmit={(event) => {
              event.preventDefault()
              void save(event.currentTarget)
            }}
          >
            <div className={resourceStyles.formPair}>
              <FormField label="Where it is kept" disabled={!canEdit}>
                <SelectInput options={locations} value={setting} onValueChange={(value) => setSetting(value ?? "auto")} disabled={!canEdit} />
              </FormField>
              <FormField label="Size" description="Set to 0 to turn the cache off." disabled={!canEdit}>
                <NumberField unit="MB" value={size} onValueChange={(value: number | null) => setSize(value)} min={0} step={512} format={{ useGrouping: false }} disabled={!canEdit} />
              </FormField>
            </div>
            <SaveBar canEdit={canEdit} dirty={dirty} pending={pending} onDiscard={() => { setSetting(build.cache_backend ?? "auto"); setSize(build.cache_mb ?? 4096) }} />
          </form>
          {data.cache_mb > 0 ? (
            <UsageMeter
              label="Used"
              value={data.used_bytes / MIB}
              max={data.cache_mb}
              unit="MB"
              note="When it’s full, the branches used longest ago are cleared first."
            />
          ) : null}
          <DataTable
            label="Build caches by branch"
            dense
            rows={groups}
            rowKey={(row) => row.branch}
            empty="Nothing cached yet: the next build fills it."
            columns={[
              {
                key: "branch",
                header: "Branch",
                cell: (row) => (
                  <StackedCell
                    primary={row.branch}
                    secondary={row.entries
                      .map((entry) => [entry.component || null, entry.arch, entry.backend === "local" ? (entry.server_name ?? "a build server") : "image registry"].filter(Boolean).join(" · "))
                      .join(", ")}
                    mono
                  />
                ),
              },
              {
                key: "size",
                header: "Size",
                align: "end",
                cell: (row) => formatBytes(row.sizeBytes),
                sortValue: (row) => row.sizeBytes,
              },
              {
                key: "hits",
                header: "Reused from earlier builds",
                align: "end",
                hideOnNarrow: true,
                cell: (row) => {
                  const cached = row.entries.reduce((sum, entry) => sum + (entry.hit_rate ?? 0) * entry.builds, 0)
                  const builds = row.entries.reduce((sum, entry) => sum + (entry.hit_rate === null || entry.hit_rate === undefined ? 0 : entry.builds), 0)
                  return builds ? formatRate(cached / builds) : "—"
                },
              },
              {
                key: "used",
                header: "Last used",
                align: "end",
                muted: true,
                hideOnNarrow: true,
                cell: (row) => (
                  <time dateTime={row.lastUsed} title={formatDateTime(row.lastUsed)}>
                    {formatRelative(row.lastUsed)}
                  </time>
                ),
              },
              ...(canEdit
                ? [
                    {
                      key: "clear",
                      header: "",
                      align: "end" as const,
                      cell: (row: (typeof groups)[number]) => (
                        <Button variant="ghost" size="sm" onClick={() => setClearing({ branch: row.branch })} aria-label={`Clear the cache of ${row.branch}`}>
                          Clear
                        </Button>
                      ),
                    },
                  ]
                : []),
            ]}
          />
          {canEdit ? (
            <div>
              <Button variant="ghost" onClick={() => setClearing({ branch: null })}>
                Clear all build caches
              </Button>
            </div>
          ) : null}
        </div>
      )}
      <ConfirmDialog
        open={clearing !== null}
        onOpenChange={(open) => (open ? undefined : setClearing(null))}
        title={clearing?.branch ? `Clear the cache of ${clearing.branch}?` : "Clear every build cache?"}
        description={
          clearing?.branch
            ? "The next build of this branch starts from the default branch’s cache, or from scratch."
            : "The next build starts from scratch and takes longer. Caches on every build server and in the image registry are removed."
        }
        confirmLabel="Clear cache"
        onConfirm={async () => {
          const result = await api.post<BuildCacheCleared>(`/resources/${resource.id}/build-cache/clear`, undefined, {
            query: clearing?.branch ? { branch: clearing.branch } : {},
          })
          notify.success("Clearing the build cache", { description: clearedText(result) })
          setClearing(null)
          await invalidate(key)
        }}
      />
    </Section>
  )
}
