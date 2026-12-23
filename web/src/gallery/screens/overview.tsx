"use client"

// The Overview rendered from its real view with sample data, for review and screenshots. Nothing here talks to the API.
import type { Route } from "next"
import { useMemo } from "react"
import { useAttentionEntries } from "@/components/shell/attention-context"
import { PageHeader } from "@/components/ui/page-header"
import { OverviewView, type OverviewDeploy } from "@/features/overview/overview-view"
import type { Project } from "@/lib/api/types"
import { useNow } from "@/lib/data"
import { mockRoutes } from "../fixtures"
import { SampleTag } from "../sample-tag"
import { sampleBackupList } from "./backups"
import { samplePool } from "./server-pool"

const ORG = "0193b3f2-0000-7000-8000-000000000001"
const MIN = 60_000
const HOUR = 60 * MIN
const DAY = 24 * HOUR

function project(now: number, id: string, name: string, over: Partial<NonNullable<Project["summary"]>>, deployedAgo: number): Project {
  const iso = (ago: number) => new Date(now - ago).toISOString()
  return {
    id,
    org_id: ORG,
    slug: name,
    name,
    description: "",
    created_at: iso(60 * DAY),
    updated_at: iso(DAY),
    summary: { resources: 0, running: 0, degraded: 0, failed: 0, deploying: 0, stopped: 0, not_deployed: 0, unknown: 0, last_deployed_at: iso(deployedAgo), ...over },
  }
}

function samples(now: number) {
  const iso = (ago: number) => new Date(now - ago).toISOString()
  const projects: Project[] = [
    project(now, "p-larchwood", "larchwood", { resources: 12, running: 8, degraded: 1, failed: 1, attention: { state: "failed", resource_id: "r-worker", resource_name: "worker", environment_id: "e-prod", environment_name: "production" } }, 42 * MIN),
    project(now, "p-harbor", "harbor-api", { resources: 6, running: 6 }, 3 * HOUR),
    project(now, "p-atlas", "atlas-docs", { resources: 2, running: 2 }, 6 * DAY),
    project(now, "p-billing", "billing", { resources: 4, running: 3, deploying: 1, attention: { state: "deploying", resource_id: "r-ledger", resource_name: "ledger", environment_id: "e-staging", environment_name: "staging" } }, 2 * MIN),
  ]
  const deploys: OverviewDeploy[] = [
    { id: "d-1", tone: "progress", text: <>tomasz started a deploy of <b translate="no">ledger</b> (#212) in staging</>, project: "billing", at: iso(2 * MIN) },
    { id: "d-2", tone: "danger", text: <>Kubeify’s deploy of <b translate="no">worker</b> (#1483) failed while starting</>, project: "larchwood", at: iso(42 * MIN) },
    { id: "d-3", text: <>mira deployed <b translate="no">api</b> (#1482) in production</>, project: "larchwood", at: iso(48 * MIN) },
    { id: "d-4", text: <>ade deployed <b translate="no">gateway</b> (#88) in production</>, project: "harbor-api", at: iso(3 * HOUR) },
    { id: "d-5", text: <>tomasz deployed <b translate="no">docs</b> (#31) in production</>, project: "atlas-docs", at: iso(6 * DAY) },
  ]
  return { projects, deploys, servers: samplePool(now), backups: sampleBackupList(now) }
}

export function OverviewSample() {
  const now = useNow(60_000)
  const data = useMemo(() => samples(now || Date.UTC(2026, 11, 3, 12)), [now])
  // The shell's sample attention list (the same one the sidebar marks).
  const attention = useAttentionEntries()
  return (
    <>
      <PageHeader title="Overview" topbarEnd={<SampleTag />} />
      <OverviewView
        attention={attention}
        projects={data.projects}
        deploys={data.deploys}
        servers={data.servers}
        backups={data.backups}
        version="1.2.0"
        instanceUpdates
        now={now}
        newProjectHref={mockRoutes.projects}
        addServerHref={"/_gallery/screens/server-pool" as Route}
      />
    </>
  )
}
