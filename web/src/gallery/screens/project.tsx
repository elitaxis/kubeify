"use client"

import Link from "next/link"
import { Plus } from "lucide-react"
import { ActivityFeed } from "@/components/ui/activity"
import { ApprovalCard } from "@/components/ui/approval-card"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { ChangeList } from "@/components/ui/diff-view"
import { EnvironmentBand } from "@/components/ui/environment-band"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { activity, environments, mockRoutes, pendingChanges, resources, type SampleResource } from "../fixtures"
import { SampleTag } from "../sample-tag"
import styles from "./screens.module.css"

const resourceColumns: Column<SampleResource>[] = [
  {
    key: "name",
    header: "Name",
    cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={row.image} mono={row.imageMono} hideSecondaryOnNarrow />,
    sortValue: (row) => row.name,
  },
  { key: "kind", header: "Type", cell: (row) => row.kind, sortValue: (row) => row.kind, muted: true, hideOnNarrow: true },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} detail={row.detail} /> },
  { key: "deployed", header: "Deployed", cell: (row) => row.deployedLabel, sortValue: (row) => row.deployedMinutesAgo, align: "end", muted: true, hideOnNarrow: true },
]

export function ProjectMock() {
  return (
    <>
      <PageHeader
        title="larchwood"
        trail={[{ label: "Projects", href: mockRoutes.projects }]}
        topbarEnd={<SampleTag />}
        meta={
          <>
            <span>3 environments</span>
            <span>12 resources</span>
            <a className="link hide-narrow" href="https://github.com/larchwood/platform" rel="noreferrer">
              github.com/larchwood/platform
            </a>
          </>
        }
        actions={
          <Button>
            <Plus aria-hidden="true" />
            New resource
          </Button>
        }
      />
      <EnvironmentBand current="production" environments={environments.map((env) => ({ ...env, href: mockRoutes.project }))} />
      <div className={styles.split}>
        <div className={styles.stack}>
          <Section id="approvals" title="Waiting for approval" description="1">
            <ApprovalCard
              id="project-approval"
              title="Deploy api 4.12.1 to production"
              requester="mira"
              requestedLabel="7 min ago"
              summary="2 variables changed"
              environment="production"
              policy="Needs 1 Maintainer approval. You are a Maintainer."
              emphasis
              change={<ChangeList label="Variable changes" changes={pendingChanges} />}
              onApprove={() => {
                notify.success("Approved", { description: "Deploy #1483 starts now. Sample only." })
              }}
            />
          </Section>
          <Section id="resources" title="Resources in production" description="5">
            <DataTable
              label="Resources in production"
              columns={resourceColumns}
              rows={resources}
              rowKey={(row) => row.id}
              rowHref={(row) => (row.id === "api" ? mockRoutes.app : mockRoutes.project)}
            />
          </Section>
        </div>
        <Section
          id="activity"
          title="Activity"
          actions={
            <Link href={mockRoutes.project} className="link muted">
              View all
            </Link>
          }
        >
          <ActivityFeed
            days={activity.map((day) => ({
              ...day,
              entries: day.entries.map((entry) =>
                entry.id === "a5"
                  ? {
                      ...entry,
                      detail: (
                        <>
                          Failed at build ·{" "}
                          <Link href={mockRoutes.deployLog} className="link">
                            View log
                          </Link>
                        </>
                      ),
                    }
                  : entry,
              ),
            }))}
          />
        </Section>
      </div>
    </>
  )
}
