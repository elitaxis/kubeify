"use client"

import type { Route } from "next"
import Link from "next/link"
import { RotateCcw } from "lucide-react"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Copyable, Ref } from "@/components/ui/copyable"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DeployStages } from "@/components/ui/deploy-stages"
import { DetailList } from "@/components/ui/detail-list"
import { UsageMeter } from "@/components/ui/meter"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { RESOURCE_TABS, ResourceTabs, tabsFrom } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import type { Tone } from "@/components/ui/symbol"
import { SAMPLE_NOTE } from "../fixtures"
import styles from "./screens.module.css"

interface Replica {
  id: string
  server: string
  tone: Tone
  status: string
  restarts: number
  uptime: string
  memory: string
}

const replicas: Replica[] = [
  { id: "api-7f9c4-2xk8q", server: "ams-1", tone: "success", status: "Ready", restarts: 0, uptime: "42 min", memory: "312 MB" },
  { id: "api-7f9c4-9wmtn", server: "ams-2", tone: "success", status: "Ready", restarts: 0, uptime: "41 min", memory: "298 MB" },
  { id: "api-7f9c4-r4j1d", server: "ams-2", tone: "success", status: "Ready", restarts: 1, uptime: "39 min", memory: "305 MB" },
]

const replicaColumns: Column<Replica>[] = [
  { key: "id", header: "Replica", cell: (row) => <span className="mono">{row.id}</span>, sortValue: (row) => row.id },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} /> },
  { key: "server", header: "Server", cell: (row) => row.server, sortValue: (row) => row.server, muted: true },
  { key: "restarts", header: "Restarts", cell: (row) => row.restarts, sortValue: (row) => row.restarts, align: "end", mono: true },
  { key: "uptime", header: "Up", cell: (row) => row.uptime, align: "end", muted: true },
  { key: "memory", header: "Memory", cell: (row) => row.memory, align: "end", mono: true },
]

export function AppMock() {
  const [tab, setTab] = useState("overview")
  return (
    <>
      <PageHeader
        title="api"
        trail={[{ label: "Projects", href: "/projects" }, { label: "larchwood", href: "/_gallery/screens/project" as Route }, { label: "production" }]}
        status={<Status tone="success" label="Running" detail="3 of 3 healthy" size="md" />}
        meta={
          <>
            <Ref>app_7f3k2q</Ref>
            <span>App · ghcr.io/larchwood/api</span>
            <span>Deployed 42 min ago by tomasz</span>
          </>
        }
        actions={
          <>
            <Button>Roll Back to #1481</Button>
            <Button variant="primary">
              <RotateCcw aria-hidden="true" />
              Redeploy
            </Button>
          </>
        }
      />
      <div className={styles.mockNote}>
        <Notice title="Static mock">{SAMPLE_NOTE}</Notice>
      </div>
      <ResourceTabs label="api" tabs={tabsFrom(RESOURCE_TABS)} value={tab} onValueChange={setTab}>
        {(value) =>
          value !== "overview" ? (
            <p className={styles.panel}>This tab is designed in a later phase.</p>
          ) : (
            <div className={styles.main}>
              <Notice
                tone="pending"
                title="A newer deploy is waiting for approval"
                action={
                  <Link href={"/_gallery/screens/project" as Route} className={styles.inlineLink}>
                    Review
                  </Link>
                }
              >
                api 4.12.1, requested by mira 7 min ago. Production deploys need one Maintainer approval.
              </Notice>
              <Section
                id="current-deploy"
                title="Current Deploy"
                actions={
                  <Link href={"/_gallery/screens/deploy-log" as Route} className={styles.inlineLink}>
                    View Log
                  </Link>
                }
              >
                <div className={styles.main} style={{ gap: "var(--space-6)" }}>
                  <DeployStages
                    label="Deploy #1482 stages"
                    stages={[
                      { name: "Queued", tone: "success", duration: "0:02" },
                      { name: "Build", tone: "success", duration: "1:48" },
                      { name: "Push", tone: "success", duration: "0:21" },
                      { name: "Roll out", tone: "success", duration: "1:12" },
                      { name: "Healthy", tone: "success", duration: "0:30" },
                    ]}
                  />
                  <DetailList
                    columns={2}
                    items={[
                      { term: "Deploy", value: <Ref>#1482</Ref> },
                      { term: "Commit", value: <span><span className="mono">9c1e4b2</span> Cache tenant lookups for 30 s</span> },
                      { term: "Image", value: <span className="mono">ghcr.io/larchwood/api:4.12.1</span> },
                      { term: "Took", value: <span className="mono">3m 53s</span> },
                    ]}
                  />
                </div>
              </Section>
              <div className={styles.two}>
                <Section id="replicas" title="Replicas">
                  <DataTable label="Replicas" columns={replicaColumns} rows={replicas} rowKey={(row) => row.id} />
                </Section>
                <Section id="usage" title="Usage" description="Across all replicas, last 5 minutes.">
                  <div className={styles.meters}>
                    <UsageMeter label="CPU" value={38} max={100} note="Limit 1.5 cores per replica" />
                    <UsageMeter label="Memory" value={0.9} max={1.5} unit="GB" />
                  </div>
                </Section>
              </div>
              <Section id="connect" title="Connect">
                <DetailList
                  items={[
                    { term: "Public", value: <Copyable value="https://api.larchwood.example" label="public URL" /> },
                    { term: "Inside the project", value: <Copyable value="http://api.production.internal:8080" label="internal URL" /> },
                    { term: "Health check", value: <span className="mono">GET /healthz every 10 s</span> },
                  ]}
                />
              </Section>
            </div>
          )
        }
      </ResourceTabs>
    </>
  )
}
