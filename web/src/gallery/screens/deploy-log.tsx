"use client"

import { X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Ref } from "@/components/ui/copyable"
import { DeployStages } from "@/components/ui/deploy-stages"
import { LogViewer } from "@/components/ui/log-viewer"
import { PageHeader } from "@/components/ui/page-header"
import { Status } from "@/components/ui/status"
import { deployLog, mockRoutes } from "../fixtures"
import { SampleTag } from "../sample-tag"

export function DeployLogMock() {
  return (
    <>
      <PageHeader
        title="Deploy #1483"
        crumb="#1483"
        trail={[
          { label: "larchwood", href: mockRoutes.project },
          { label: "production", href: mockRoutes.project, locked: true },
          { label: "api", href: mockRoutes.app },
          { label: "Deployments", href: mockRoutes.app },
        ]}
        topbarEnd={<SampleTag />}
        status={<Status tone="progress" label="Building" detail="1m 12s elapsed" />}
        meta={
          <>
            <span>
              <Ref>e71d0c3</Ref> Retry tenant cache misses once
            </span>
            <span className="hide-narrow">by mira, approved by tomasz</span>
          </>
        }
        actions={
          <Button>
            <X aria-hidden="true" />
            Cancel deploy
          </Button>
        }
      />
      <div>
        <DeployStages
          label="Deploy #1483 stages"
          stages={[
            { name: "Queued", tone: "success", duration: "0:04" },
            { name: "Build", tone: "progress", duration: "1:12" },
            { name: "Push", tone: "idle" },
            { name: "Roll out", tone: "idle" },
            { name: "Healthy", tone: "idle" },
          ]}
        />
        <div style={{ marginTop: "var(--space-5)" }}>
          <LogViewer label="Build log for deploy #1483" lines={deployLog} height="52.25rem" status="Streaming from builder on ams-1" live fileName="deploy-1483" />
        </div>
      </div>
    </>
  )
}
