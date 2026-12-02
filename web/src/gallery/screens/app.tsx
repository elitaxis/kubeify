"use client"

import Link from "next/link"
import { RotateCw, Undo2 } from "lucide-react"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { Ref } from "@/components/ui/copyable"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DeployStages } from "@/components/ui/deploy-stages"
import { DetailList } from "@/components/ui/detail-list"
import { UsageMeter } from "@/components/ui/meter"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { RESOURCE_TABS, ResourceTabs, tabsFrom } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { Status, type Tone } from "@/components/ui/status"
import { deployments, mockRoutes } from "../fixtures"
import { SampleTag } from "../sample-tag"
import styles from "./screens.module.css"

interface Replica {
  id: string
  server: string
  tone: Tone
  status: string
  restarts: number
  memory: string
}

const replicas: Replica[] = [
  { id: "api-7f9c4-2xk8q", server: "ams-1", tone: "success", status: "Ready", restarts: 0, memory: "312 MB" },
  { id: "api-7f9c4-9wmtn", server: "ams-2", tone: "success", status: "Ready", restarts: 0, memory: "298 MB" },
  { id: "api-7f9c4-r4j1d", server: "ams-2", tone: "success", status: "Ready", restarts: 1, memory: "305 MB" },
]

const replicaColumns: Column<Replica>[] = [
  { key: "id", header: "Name", cell: (row) => row.id, mono: true },
  { key: "server", header: "Server", cell: (row) => row.server },
  { key: "status", header: "State", cell: (row) => <Status tone={row.tone} label={row.status} />, hideOnNarrow: true },
  { key: "restarts", header: "Restarts", cell: (row) => row.restarts, align: "end" },
  { key: "memory", header: "Memory", cell: (row) => row.memory, align: "end" },
]

type Deployment = (typeof deployments)[number]
const deploymentColumns: Column<Deployment>[] = [
  { key: "number", header: "Deploy", cell: (row) => `#${row.number}`, sortValue: (row) => row.number, width: "6rem" },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} />, sortValue: (row) => row.status, width: "9rem" },
  { key: "message", header: "Commit", cell: (row) => row.message, sortValue: (row) => row.message },
  { key: "sha", header: "SHA", cell: (row) => row.commit, mono: true, muted: true, width: "6rem", hideOnNarrow: true },
  { key: "author", header: "By", cell: (row) => row.author, sortValue: (row) => row.author, muted: true, width: "6rem", hideOnNarrow: true },
  { key: "duration", header: "Took", cell: (row) => `${Math.floor(row.durationSeconds / 60)}m ${row.durationSeconds % 60}s`, sortValue: (row) => row.durationSeconds, align: "end", width: "5rem", hideOnNarrow: true },
]

export function AppMock() {
  const [tab, setTab] = useState("overview")
  return (
    <>
      <PageHeader
        title="api"
        trail={[{ label: "Projects", href: mockRoutes.projects }, { label: "larchwood", href: mockRoutes.project }, { label: "production", href: mockRoutes.project, locked: true }]}
        topbarEnd={<SampleTag />}
        status={<Status tone="success" label="Running" detail="3 of 3 healthy" />}
        meta={
          <>
            <span>App</span>
            <span className="mono hide-narrow">ghcr.io/larchwood/api:4.12.1</span>
          </>
        }
        actions={
          <>
            <Button>
              <Undo2 aria-hidden="true" />
              Roll back to #1481
            </Button>
            <Button variant="primary">
              <RotateCw aria-hidden="true" />
              Redeploy
            </Button>
          </>
        }
      />
      <ResourceTabs label="api" tabs={tabsFrom(RESOURCE_TABS)} value={tab} onValueChange={setTab}>
        {(value) =>
          value === "deployments" ? (
            <DataTable
              label="Deployments of api"
              columns={deploymentColumns}
              rows={deployments}
              rowKey={(row) => row.id}
              rowHref={() => mockRoutes.deployLog}
              height="32rem"
              footer={<span>{deployments.length} deploys</span>}
            />
          ) : value !== "overview" ? (
            <p className={styles.panelNote}>This tab arrives in a later phase.</p>
          ) : (
            <div className={styles.panelStack}>
              <Notice
                tone="pending"
                title="A newer deploy is waiting for approval"
                action={
                  <Link href={mockRoutes.project} className={buttonClass({ size: "sm" })}>
                    Review
                  </Link>
                }
              >
                Requested by mira 7 min ago · changes 2 variables
              </Notice>
              <div className={styles.split}>
                <div className={styles.stack}>
                  <Section
                    id="current-deploy"
                    title="Current deploy"
                    actions={
                      <button type="button" className={`link ${styles.linkButton}`} onClick={() => setTab("deployments")}>
                        All deployments
                      </button>
                    }
                  >
                    <DetailList
                      items={[
                        {
                          term: "Deploy",
                          value: (
                            <>
                              <span>#1482</span>
                              <span className={styles.muted}>by tomasz · 42 min ago</span>
                            </>
                          ),
                        },
                        {
                          term: "Commit",
                          value: (
                            <>
                              <Ref>9c1e4b2</Ref>
                              <span>Cache tenant lookups for 30 s</span>
                            </>
                          ),
                        },
                        { term: "Image", value: <span className="mono">ghcr.io/larchwood/api:4.12.1</span> },
                        { term: "Duration", value: "3m 53s" },
                      ]}
                    />
                    <div className={styles.after}>
                      <DeployStages
                        label="Deploy #1482 stages, each as wide as it took"
                        layout="proportional"
                        stages={[
                          { name: "Queued", tone: "success", duration: "0:02" },
                          { name: "Build", tone: "success", duration: "1:48" },
                          { name: "Push", tone: "success", duration: "0:21" },
                          { name: "Roll out", tone: "success", duration: "1:12" },
                          { name: "Healthy", tone: "success", duration: "0:30" },
                        ]}
                      />
                    </div>
                  </Section>
                  <Section id="replicas" title="Replicas" description="3 of 3 ready">
                    <DataTable label="Replicas" columns={replicaColumns} rows={replicas} rowKey={(row) => row.id} dense />
                  </Section>
                </div>
                <div className={styles.stack}>
                  <Section id="usage" title="Usage" description="last 5 min">
                    <div className={styles.usage}>
                      <UsageMeter label="CPU" value={38} max={100} capacity="1.5 cores" />
                      <UsageMeter label="Memory" value={0.9} max={1.5} unit="GB" />
                    </div>
                  </Section>
                  <Section
                    id="networking"
                    title="Networking"
                    actions={
                      <button type="button" className={`link ${styles.linkButton}`} onClick={() => setTab("domains")}>
                        Domains
                      </button>
                    }
                  >
                    <DetailList
                      termWidth="6rem"
                      items={[
                        {
                          term: "Public",
                          value: (
                            <a className="link" href="https://api.larchwood.example" rel="noreferrer">
                              https://api.larchwood.example
                            </a>
                          ),
                        },
                        { term: "Internal", value: <span className="mono">http://api.production.internal:8080</span> },
                        {
                          term: "Health",
                          value: (
                            <span>
                              <span className="mono">GET /healthz</span> <span className={styles.muted}>every 10 s</span>
                            </span>
                          ),
                        },
                      ]}
                    />
                  </Section>
                </div>
              </div>
            </div>
          )
        }
      </ResourceTabs>
    </>
  )
}
