"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DetailList } from "@/components/ui/detail-list"
import { UsageMeter } from "@/components/ui/meter"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs, SERVER_TABS, tabsFrom } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { Status, type Tone } from "@/components/ui/status"
import { mockRoutes } from "../fixtures"
import { SampleTag } from "../sample-tag"
import styles from "./screens.module.css"

interface Workload {
  id: string
  name: string
  where: string
  tone: Tone
  status: string
  memory: number
  cpu: number
}

const workloads: Workload[] = [
  { id: "w1", name: "atlas-web", where: "atlas-docs / production", tone: "success", status: "Running", memory: 0.6, cpu: 4 },
  { id: "w2", name: "ledger", where: "billing / staging", tone: "progress", status: "Deploying", memory: 0.4, cpu: 6 },
  { id: "w3", name: "postgres", where: "billing / staging", tone: "success", status: "Running", memory: 0.3, cpu: 1 },
  { id: "w4", name: "registry-cache", where: "Kubeify", tone: "success", status: "Running", memory: 0.1, cpu: 1 },
]

const workloadColumns: Column<Workload>[] = [
  { key: "name", header: "Name", cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={row.where} />, sortValue: (row) => row.name },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} /> },
  { key: "memory", header: "Memory", cell: (row) => `${row.memory.toFixed(1)} GB`, sortValue: (row) => row.memory, align: "end" },
  { key: "cpu", header: "CPU", cell: (row) => `${row.cpu}%`, sortValue: (row) => row.cpu, align: "end", hideOnNarrow: true },
]

interface Update {
  id: string
  name: string
  from: string
  to: string
  tone: Tone
  impact: string
}

const updates: Update[] = [
  { id: "u1", name: "openssl", from: "3.5.1", to: "3.5.4", tone: "danger", impact: "Security fix, no restart" },
  { id: "u2", name: "docker-ce", from: "29.9.3", to: "29.10.0", tone: "warning", impact: "Restarts Docker, moves apps off first" },
]

const updateColumns: Column<Update>[] = [
  { key: "name", header: "Software", cell: (row) => row.name, mono: true },
  { key: "version", header: "Update", cell: (row) => `${row.from} → ${row.to}`, mono: true, muted: true },
  { key: "impact", header: "Impact", cell: (row) => <Status tone={row.tone} label={row.impact} /> },
]

export function ServerMock() {
  const [tab, setTab] = useState("overview")
  return (
    <>
      <PageHeader
        title="fra-1"
        trail={[{ label: "Servers", href: mockRoutes.servers }]}
        topbarEnd={<SampleTag />}
        status={<Status tone="warning" label="Warning" detail="disk 88% full" />}
        meta={
          <>
            <span className="mono">198.51.100.7</span>
            <span className="hide-narrow">Debian 13</span>
            <span className="hide-narrow">Docker 29.9.3</span>
          </>
        }
        actions={<Button variant="primary">Review 2 updates</Button>}
      />
      <ResourceTabs label="fra-1" tabs={tabsFrom(SERVER_TABS)} value={tab} onValueChange={setTab}>
        {(value) =>
          value !== "overview" ? (
            <p className={styles.panelNote}>This tab arrives in a later phase.</p>
          ) : (
            <div className={styles.panelStack}>
              <Notice tone="warning" title="Unused images take 9.2 GB" action={<Button size="sm">Free up disk space</Button>}>
                Removing them brings the disk back under 70%.
              </Notice>
              <div className={styles.split}>
                <div className={styles.stack}>
                  <Section id="workloads" title="Apps">
                    <DataTable label="Apps on fra-1" columns={workloadColumns} rows={workloads} rowKey={(row) => row.id} />
                  </Section>
                  <Section id="updates" title="Updates">
                    <DataTable label="Updates for fra-1" columns={updateColumns} rows={updates} rowKey={(row) => row.id} dense />
                  </Section>
                </div>
                <div className={styles.stack}>
                  <Section id="usage" title="Usage" description="last 5 min">
                    <div className={styles.usage}>
                      <UsageMeter label="CPU" value={12} max={100} capacity="2 cores" />
                      <UsageMeter label="Memory" value={1.4} max={4} unit="GB" />
                      <UsageMeter label="Disk" value={35.2} max={40} unit="GB" />
                    </div>
                  </Section>
                  <Section id="details" title="Details">
                    <DetailList
                      termWidth="6.5rem"
                      items={[
                        { term: "Server ID", value: <Copyable value="srv_6tq0pe" label="server ID" /> },
                        { term: "Address", value: <Copyable value="198.51.100.7" label="address" /> },
                        { term: "Kernel", value: <span className="mono">6.12.9-amd64</span> },
                        { term: "Kubeify agent", value: <Status tone="success" label="0.4.0, connected" /> },
                        { term: "Enrolled", value: "Nov 2, 2026 by mira" },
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
