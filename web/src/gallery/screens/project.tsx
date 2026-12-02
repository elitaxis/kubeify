"use client"

import type { Route } from "next"
import Link from "next/link"
import { Lock, Plus } from "lucide-react"
import { useState } from "react"
import { ActivityFeed } from "@/components/ui/activity"
import { ApprovalCard } from "@/components/ui/approval-card"
import { Button } from "@/components/ui/button"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DiffView } from "@/components/ui/diff-view"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { StatusSymbol, type Tone } from "@/components/ui/symbol"
import { activity, environments, resources, SAMPLE_NOTE, type SampleResource } from "../fixtures"
import styles from "./screens.module.css"

type Env = (typeof environments)[number]

const strips: Record<string, Tone[]> = {
  production: ["success", "success", "warning", "success", "idle"],
  staging: ["success", "success", "success", "success", "idle"],
  "preview-482": ["progress", "idle"],
}

const envColumns: Column<Env>[] = [
  {
    key: "name",
    header: "Environment",
    cell: (env) => (
      <span className={styles.envName} translate="no">
        {env.name}
        {env.protectedEnv ? (
          <span className={styles.protected}>
            <Lock aria-hidden="true" />
            Protected
          </span>
        ) : null}
      </span>
    ),
    sortValue: (env) => env.name,
  },
  { key: "status", header: "Status", cell: (env) => <Status tone={env.tone} label={env.summary} /> },
  {
    key: "resources",
    header: "Resources",
    cell: (env) => (
      <span className={styles.strip} aria-hidden="true">
        {(strips[env.name] ?? []).map((tone, index) => (
          <StatusSymbol key={`${env.name}-${index}`} tone={tone} />
        ))}
      </span>
    ),
  },
  { key: "deploy", header: "Last deploy", cell: (env) => (env.name === "production" ? "42 min ago" : env.name === "staging" ? "41 min ago" : "now"), align: "end", muted: true },
]

const resourceColumns: Column<SampleResource>[] = [
  {
    key: "name",
    header: "Name",
    cell: (row) =>
      row.id === "api" ? (
        <Link href={"/_gallery/screens/app" as Route} className={styles.inlineLink} translate="no">
          {row.name}
        </Link>
      ) : (
        <span translate="no" style={{ fontWeight: 600 }}>
          {row.name}
        </span>
      ),
    sortValue: (row) => row.name,
  },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} detail={row.detail} />, sortValue: (row) => row.status },
  { key: "kind", header: "Kind", cell: (row) => row.kind, sortValue: (row) => row.kind, muted: true },
  { key: "deployed", header: "Deployed", cell: (row) => row.deployedLabel, sortValue: (row) => row.deployedMinutesAgo, align: "end", muted: true },
]

export function ProjectMock() {
  const [env] = useState("production")
  return (
    <>
      <PageHeader
        title="larchwood"
        trail={[{ label: "Projects", href: "/projects" }]}
        description="Customer-facing API, web app and background jobs."
        meta={
          <>
            <span>3 environments</span>
            <span>12 resources</span>
            <span>4 members</span>
          </>
        }
        actions={
          <Button variant="primary">
            <Plus aria-hidden="true" />
            New Resource
          </Button>
        }
      />
      <div className={styles.mockNote}>
        <Notice title="Static mock">{SAMPLE_NOTE}</Notice>
      </div>
      <div className={styles.split}>
        <div className={styles.main}>
          <Section id="environments" title="Environments">
            <DataTable label="Environments" columns={envColumns} rows={environments} rowKey={(row) => row.name} />
          </Section>
          <Section id="resources" title={`Resources in ${env}`} description="api, web and worker share one image; worker is short a replica on ams-2.">
            <DataTable label={`Resources in ${env}`} columns={resourceColumns} rows={resources} rowKey={(row) => row.id} defaultSort={{ key: "status", direction: "ascending" }} />
          </Section>
        </div>
        <aside className={styles.side} aria-label="Approvals and activity">
          <Section id="approvals" title="Waiting for You">
            <ApprovalCard
              id="project-approval"
              title="Deploy api 4.12.1 to production"
              requester="mira"
              requestedLabel="7 min ago"
              environment="production"
              expiresLabel="Expires in 23 h"
              policy="Needs one Maintainer approval."
              change={<DiffView label="2 variables changed" before={"WORKER_CONCURRENCY=4\nDATABASE_POOL_SIZE=10"} after={"WORKER_CONCURRENCY=8\nDATABASE_POOL_SIZE=20"} />}
            />
          </Section>
          <Section id="activity" title="Activity">
            <ActivityFeed days={activity} />
          </Section>
        </aside>
      </div>
    </>
  )
}
