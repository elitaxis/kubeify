"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DetailList } from "@/components/ui/detail-list"
import { UsageMeter } from "@/components/ui/meter"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs, SERVER_TABS, tabsFrom } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import type { Tone } from "@/components/ui/symbol"
import { SAMPLE_NOTE } from "../fixtures"
import styles from "./screens.module.css"

interface Workload {
  id: string
  name: string
  project: string
  tone: Tone
  status: string
  memory: number
  cpu: number
}

const workloads: Workload[] = [
  { id: "w1", name: "postgres", project: "larchwood / production", tone: "success", status: "Running", memory: 6.1, cpu: 22 },
  { id: "w2", name: "worker", project: "larchwood / production", tone: "warning", status: "1 of 2 healthy", memory: 3.4, cpu: 61 },
  { id: "w3", name: "api", project: "larchwood / production", tone: "success", status: "Running", memory: 0.6, cpu: 14 },
  { id: "w4", name: "metabase", project: "internal-tools / production", tone: "success", status: "Running", memory: 2.2, cpu: 4 },
  { id: "w5", name: "api", project: "larchwood / staging", tone: "success", status: "Running", memory: 0.5, cpu: 3 },
]

const columns: Column<Workload>[] = [
  { key: "name", header: "Workload", cell: (row) => <strong translate="no">{row.name}</strong>, sortValue: (row) => row.name },
  { key: "project", header: "Project / environment", cell: (row) => row.project, sortValue: (row) => row.project, muted: true },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} /> },
  { key: "memory", header: "Memory", cell: (row) => `${row.memory.toFixed(1)} GB`, sortValue: (row) => row.memory, align: "end", mono: true },
  { key: "cpu", header: "CPU", cell: (row) => `${row.cpu}%`, sortValue: (row) => row.cpu, align: "end", mono: true },
]

export function ServerMock() {
  const [tab, setTab] = useState("overview")
  return (
    <>
      <PageHeader
        title="ams-2"
        trail={[{ label: "Servers", href: "/servers" }]}
        status={<Status tone="warning" label="High memory" detail="91% used" size="md" />}
        meta={
          <>
            <span className="mono">10.42.0.12</span>
            <span>Debian 13 · Docker 28.1</span>
            <span>Workloads, database</span>
          </>
        }
        actions={<Button variant="primary">Review 3 Updates</Button>}
      />
      <div className={styles.mockNote}>
        <Notice title="Static mock">{SAMPLE_NOTE}</Notice>
      </div>
      <ResourceTabs label="ams-2" tabs={tabsFrom(SERVER_TABS)} value={tab} onValueChange={setTab}>
        {(value) =>
          value !== "overview" ? (
            <p className={styles.panel}>This tab is designed in a later phase.</p>
          ) : (
            <div className={styles.main}>
              <Notice tone="warning" title="Memory has been above 90% for 25 minutes">
                worker on this server is short a replica. Moving metabase to ams-1 frees 2.2 GB.
              </Notice>
              <div className={styles.two}>
                <Section id="capacity" title="Capacity" description="Live, sampled every 10 s.">
                  <div className={styles.meters}>
                    <UsageMeter label="CPU" value={58} max={100} note="8 cores" />
                    <UsageMeter label="Memory" value={14.6} max={16} unit="GB" />
                    <UsageMeter label="Disk" value={142} max={200} unit="GB" />
                    <div className={styles.load}>
                      <span className="muted">Load</span>
                      <span>3.12</span>
                      <span>2.87</span>
                      <span>2.40</span>
                    </div>
                  </div>
                </Section>
                <Section id="details" title="Details">
                  <DetailList
                    items={[
                      { term: "Server ID", value: <Copyable value="srv_6tq0pe" label="server ID" /> },
                      { term: "Private address", value: <Copyable value="10.42.0.12" label="private address" /> },
                      { term: "Kernel", value: <span className="mono">6.12.9-amd64</span> },
                      { term: "Agent", value: <Status tone="success" label="0.4.0, connected" /> },
                      { term: "Enrolled", value: "Nov 2, 2026 by mira" },
                    ]}
                  />
                </Section>
              </div>
              <Section id="workloads" title="Workloads" description="The 5 largest of 7, by memory.">
                <DataTable label="Workloads on ams-2" columns={columns} rows={workloads} rowKey={(row) => row.id} defaultSort={{ key: "memory", direction: "descending" }} />
              </Section>
              <Section id="updates" title="Updates">
                <ul className={styles.updates}>
                  <li>
                    <span className={styles.updateName}>docker-ce 28.1.1 → 28.2.0</span>
                    <Status tone="warning" label="Restarts Docker" />
                    <span className={styles.updateNote}>Kubeify drains this server first; workloads move to ams-1 for about 2 minutes.</span>
                  </li>
                  <li>
                    <span className={styles.updateName}>openssl 3.5.1 → 3.5.4</span>
                    <Status tone="danger" label="Security" />
                    <span className={styles.updateNote}>Fixes CVE-2026-1123. No restart needed.</span>
                  </li>
                  <li>
                    <span className={styles.updateName}>kubeify-agent 0.4.0 → 0.4.1</span>
                    <Status tone="idle" label="Routine" />
                  </li>
                </ul>
              </Section>
            </div>
          )
        }
      </ResourceTabs>
    </>
  )
}
