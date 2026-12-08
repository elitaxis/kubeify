"use client"

import type { Route } from "next"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DetailList } from "@/components/ui/detail-list"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { Skeleton, SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import type { UpdatesOverview, VersionResponse } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { RequireInstanceAdmin } from "./instance-gate"
import { SettingsBody } from "./settings-body"

const dateFormat = new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeZone: "UTC" })

function formatBuildDate(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : `${dateFormat.format(date)} (UTC)`
}

function UpdatesValue({ updates }: { updates: UpdatesOverview }) {
  if (updates.active_run) return <Status tone="progress" label="Updating now" />
  if (updates.available) return <Status tone="warning" label={`${updates.available.version} available`} />
  if (!updates.discovery_enabled) return <span>Not checking for releases</span>
  return <span>Up to date</span>
}

// The Kubeify server this dashboard talks to: what runs, and whether a newer release waits.
function About() {
  const version = useApi<VersionResponse>("/version")
  const updates = useApi<UpdatesOverview>("/instance/updates")
  if (version.error && !version.data) {
    return (
      <Notice
        tone="danger"
        title="Couldn’t reach the Kubeify API"
        action={
          <Button size="sm" onClick={() => void version.reload()}>
            Try again
          </Button>
        }
      >
        The server may be restarting. Check that <code>kubeify-server</code> is running, then try again.
      </Notice>
    )
  }
  if (!version.data) return <SkeletonLines lines={5} label="Loading instance details…" />
  const data = version.data
  return (
    <DetailList
      label="Instance details"
      items={[
        { term: "Server version", value: <span className="mono">{data.version}</span> },
        {
          term: "Updates",
          value: updates.data ? <UpdatesValue updates={updates.data} /> : updates.error ? <span>Couldn’t load</span> : <Skeleton width="8rem" />,
        },
        { term: "API", value: <span className="mono">{data.api_version}</span> },
        { term: "Commit", value: <Copyable value={data.git_commit} display={data.git_commit.slice(0, 12)} label="commit" /> },
        { term: "Built", value: formatBuildDate(data.build_date) },
      ]}
    />
  )
}

export function InstanceOverviewScreen() {
  return (
    <>
      <PageHeader title="Instance" trail={[{ label: "Settings", href: "/settings" as Route }]} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <Section id="about" title="About" description="The Kubeify server this dashboard talks to." layout="aside">
            <About />
          </Section>
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}
