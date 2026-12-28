import { useNavigate, useSearch } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { Link } from "@/components/ui/link"
import { ActivityFeed } from "@/components/ui/activity"
import { Button } from "@/components/ui/button"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { SelectInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { apiFetch, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ActivityItem, ActivityPage, Environment, Project, ProjectDetail } from "@/lib/api/types"
import { apiKey, useApi, usePolling } from "@/lib/data"
import { useSession } from "@/lib/session"
import { usePermissions } from "@/lib/workspace"
import { linkTo } from "@/lib/links"
import { useNow } from "@/lib/clock"
import { activityDays, activityLink, actorOptions, kindOptions, type ActivityKind, type ActorFilter } from "./model"
import styles from "./activity.module.css"

const PAGE_SIZE = 50
const PREVIEW_SIZE = 8

function useDays(items: readonly ActivityItem[], projectId: string, environments: readonly Environment[]) {
  const now = useNow(60_000)
  return useMemo(() => activityDays(items, now || Date.parse(items[0]?.occurred_at ?? "1970-01-01"), projectId, environments), [items, now, projectId, environments])
}

// The latest few events on the project overview; the whole feed, with filters, is one click away.
export function ActivityPreview({
  project,
  environments,
  title = "Activity",
  id = "activity",
  limit = PREVIEW_SIZE,
}: {
  project: Project
  environments: readonly Environment[]
  title?: string
  id?: string
  limit?: number
}) {
  const key = apiKey(`/projects/${project.id}/activity`, { limit })
  const page = useApi<ActivityPage>(key)
  usePolling(key, 30_000)
  const days = useDays(page.data?.items ?? [], project.id, environments)
  return (
    <Section
      id={id}
      title={title}
      actions={
        page.data?.items.length ? (
          <Link {...activityLink(project.id)} className="link muted">
            View all
          </Link>
        ) : undefined
      }
    >
      {page.error && !page.data ? (
        <LoadError error={page.error} onRetry={() => page.reload()} what="activity" />
      ) : !page.data ? (
        <SkeletonLines lines={5} label="Loading activity…" />
      ) : days.length === 0 ? (
        <p className={styles.quiet}>Deploys, approvals and changes will show up here.</p>
      ) : (
        <ActivityFeed days={days} />
      )}
    </Section>
  )
}

interface Filters {
  kind: ActivityKind | ""
  environment: string
  actor: ActorFilter | ""
}

function readFilters(search: { kind?: string; actor?: string; environment?: string }): Filters {
  const kind = search.kind ?? ""
  const actor = search.actor ?? ""
  return {
    kind: kindOptions.some((option) => option.value === kind) ? (kind as ActivityKind) : "",
    environment: search.environment ?? "",
    actor: actorOptions.some((option) => option.value === actor) ? (actor as ActorFilter) : "",
  }
}

// One project's feed: deploys, approvals, configuration, domains and certificates, backups. Filters live in the URL.
export function ProjectActivityScreen({ projectId }: { projectId: string }) {
  const navigate = useNavigate()
  const search = useSearch({ from: "/_app/projects/$projectId/activity" })
  const { state } = useSession()
  const me = state.status === "signed-in" ? state.user.id : undefined
  const detail = useApi<ProjectDetail>(`/projects/${projectId}`)
  const project = detail.data?.project
  const environments = useMemo(() => detail.data?.environments ?? [], [detail.data])
  const orgPerms = usePermissions({ orgId: project?.org_id })
  const filters = readFilters(search)
  const environment = environments.find((env) => env.slug === filters.environment || env.id === filters.environment)

  const query = {
    limit: PAGE_SIZE,
    kind: filters.kind || undefined,
    environment_id: environment?.id,
    actor: filters.actor && filters.actor !== "me" ? filters.actor : undefined,
    actor_id: filters.actor === "me" ? me : undefined,
  }
  // Wait for the environments before asking for one of them, so a slug in the URL never shows everything first.
  const ready = Boolean(detail.data) && (!filters.environment || Boolean(environment))
  const key = ready ? apiKey(`/projects/${projectId}/activity`, query) : null
  const first = useApi<ActivityPage>(key)
  usePolling(key, 30_000)
  const [older, setOlder] = useState<{ key: string | null; items: ActivityItem[]; cursor: string | null }>({ key: null, items: [], cursor: null })
  const [loadingOlder, setLoadingOlder] = useState(false)
  const extra = older.key === key ? older : null
  const items = useMemo(() => [...(first.data?.items ?? []), ...(extra?.items ?? [])], [first.data, extra])
  const cursor = extra ? extra.cursor : (first.data?.next_cursor ?? null)
  const days = useDays(items, projectId, environments)

  const setFilter = (name: keyof Filters, value: string) => {
    navigate({ ...activityLink(projectId, { ...search, [name]: value || undefined }), replace: true, resetScroll: false })
  }

  const showOlder = async () => {
    if (!cursor || !key) return
    setLoadingOlder(true)
    try {
      const page = await apiFetch<ActivityPage>(`/projects/${projectId}/activity`, { query: { ...query, cursor } })
      setOlder((previous) => ({ key, items: [...(previous.key === key ? previous.items : []), ...page.items], cursor: page.next_cursor ?? null }))
    } catch (caught) {
      notify.error("Couldn’t load older activity", { description: errorMessage(caught) })
    } finally {
      setLoadingOlder(false)
    }
  }

  const trail = [{ label: "Projects", link: linkTo({ to: "/projects" }) }, ...(project ? [{ label: project.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }) }] : [])]

  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title="Activity" trail={trail} />
        {missing ? <Notice tone="idle" title="This project doesn’t exist, or you don’t have access to it." /> : <LoadError error={detail.error} onRetry={() => detail.reload()} what="the project" />}
      </>
    )
  }

  const filtered = Boolean(filters.kind || filters.environment || filters.actor)
  return (
    <>
      <PageHeader
        title="Activity"
        trail={trail}
                actions={
          project && orgPerms.can("audit:read") ? (
            <Link to="/settings/audit" className="link muted">
              Audit log
            </Link>
          ) : undefined
        }
      />
      <div className={styles.filters} role="group" aria-label="Filter activity">
        <span className={styles.filter}>
          <SelectInput
            aria-label="Kind"
            name="activity-kind"
            options={[{ value: "", label: "Everything" }, ...kindOptions]}
            value={filters.kind}
            onValueChange={(value) => setFilter("kind", value ?? "")}
          />
        </span>
        <span className={styles.filter}>
          <SelectInput
            aria-label="Environment"
            name="activity-environment"
            options={[{ value: "", label: "All environments" }, ...environments.map((env) => ({ value: env.slug, label: env.name }))]}
            value={environment ? environment.slug : ""}
            onValueChange={(value) => setFilter("environment", value ?? "")}
          />
        </span>
        <span className={styles.filter}>
          <SelectInput
            aria-label="Who"
            name="activity-actor"
            options={[{ value: "", label: "Anyone" }, ...actorOptions]}
            value={filters.actor}
            onValueChange={(value) => setFilter("actor", value ?? "")}
          />
        </span>
        {filtered ? (
          <Button variant="ghost" size="sm" onClick={() => navigate({ ...activityLink(projectId), replace: true, resetScroll: false })}>
            Clear filters
          </Button>
        ) : null}
      </div>
      {filters.environment && detail.data && !environment ? (
        <Notice tone="idle" title={`There’s no environment “${filters.environment}” in this project.`} action={<Button size="sm" onClick={() => setFilter("environment", "")}>Show all environments</Button>} />
      ) : first.error && !first.data ? (
        <LoadError error={first.error} onRetry={() => first.reload()} what="activity" />
      ) : !first.data ? (
        <SkeletonLines lines={8} label="Loading activity…" />
      ) : days.length === 0 ? (
        <p className={styles.quiet}>{filtered ? "Nothing matches these filters." : "Deploys, approvals and changes will show up here."}</p>
      ) : (
        <div className={styles.page}>
          <ActivityFeed days={days} headingLevel={2} />
          {cursor ? (
            <div className={styles.more}>
              <Button onClick={showOlder} pending={loadingOlder}>
                Show older
              </Button>
            </div>
          ) : items.length > PAGE_SIZE / 2 ? (
            <p className={styles.end}>That’s everything.</p>
          ) : null}
        </div>
      )}
    </>
  )
}
