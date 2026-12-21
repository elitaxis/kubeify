"use client"

import { DetailList } from "@/components/ui/detail-list"
import { Status } from "@/components/ui/status"
import type { BuildPlan } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { groupLine, sourceLine } from "./build-plan-model"
import styles from "./resources.module.css"

// Which platforms a deploy builds and where each group of them builds now (decision n86). Read-only: a deploy
// places its builds again, by capacity.
export function BuildPlanSummary({ resourceId, updatedAt }: { resourceId: string; updatedAt: string }) {
  const plan = useApi<BuildPlan>(`/resources/${resourceId}/build-plan?at=${encodeURIComponent(updatedAt)}`)
  if (!plan.data) return null
  const lines = plan.data.groups.map(groupLine)
  return (
    <div>
      <p className={styles.note}>{sourceLine(plan.data)}</p>
      {lines.length > 0 && plan.data.platforms.length > 0 ? (
        <DetailList
          label="Where it builds"
          items={lines.map((line) => ({
            term: line.platforms,
            value: line.tone === "neutral" ? line.where : <Status tone={line.tone} label={line.where} />,
          }))}
        />
      ) : null}
    </div>
  )
}
