import { Link } from "@/components/ui/link"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import type { Resource } from "@/lib/api/types"
import { apiKey, useApi } from "@/lib/data"
import { plural } from "@/lib/format"
import { useNow } from "@/lib/clock"
import { backupRoutes, healthByResource, healthLine, type BackupList, type PolicyList } from "./model"
import { canBackUp } from "./schedules"
import styles from "./backups.module.css"

// Resource → Settings: where its backups are configured, in one line, with the way there.
// `level` is 3 where it sits under a heading of its own (the resource Settings tab's Backups group).
export function ResourceBackupsSettings({ resource, canRead, level }: { resource: Resource; canRead: boolean; level?: 2 | 3 }) {
  const policies = useApi<PolicyList>(canRead && canBackUp(resource) ? `/resources/${resource.id}/backup-policies` : null)
  if (!canRead || !canBackUp(resource)) return null
  const items = policies.data?.items ?? []
  const active = items.filter((item) => item.enabled && item.schedule).length
  return (
    <Section id="backups" title="Backup schedules" layout="aside" level={level}>
      <div className={styles.stack}>
        <p className={styles.muted}>{!policies.data ? "Loading…" : items.length === 0 ? "No schedules yet." : `${plural(items.length, "schedule")}, ${active} running on a schedule.`}</p>
        <p>
          <Link className="link" {...backupRoutes.resource(resource.id)}>
            Manage backups of {resource.name}
          </Link>
        </p>
      </div>
    </Section>
  )
}

// Resource → Overview (databases): the last backup at a glance.
export function ResourceBackupsCard({ resource, canRead }: { resource: Resource; canRead: boolean }) {
  const history = useApi<BackupList>(canRead ? apiKey(`/resources/${resource.id}/backups`, { limit: 20 }) : null)
  const now = useNow(60_000)
  if (!canRead) return null
  const health = healthByResource(history.data?.items ?? [])[0]
  const line = health ? healthLine(health, now || undefined) : { tone: "idle" as const, label: history.error ? "Backup status unavailable" : history.data ? "Never backed up" : "Loading…" }
  return (
    <Section
      id="backups"
      title="Backups"
      actions={
        <Link className="link muted" {...backupRoutes.resource(resource.id)}>
          View all
        </Link>
      }
    >
      <Status tone={line.tone} label={line.label} />
    </Section>
  )
}
