"use client"

import type { Route } from "next"
import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Ref } from "@/components/ui/copyable"
import { DeployStages } from "@/components/ui/deploy-stages"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Status } from "@/components/ui/status"
import { SAMPLE_NOTE, sampleLog } from "../fixtures"
import styles from "./screens.module.css"

const initial = sampleLog(640)

export function DeployLogMock() {
  const [lines, setLines] = useState<readonly LogLine[]>(initial)
  const [streaming, setStreaming] = useState(false)

  useEffect(() => {
    if (!streaming) return
    const timer = window.setInterval(() => {
      setLines((current) => {
        const next = sampleLog(current.length + 1)
        return next.length > 4000 ? current : next
      })
    }, 450)
    return () => window.clearInterval(timer)
  }, [streaming])

  return (
    <div className={styles.logPage}>
      <PageHeader
        title="Deploy #1483"
        trail={[
          { label: "Projects", href: "/projects" },
          { label: "larchwood", href: "/_gallery/screens/project" as Route },
          { label: "staging" },
          { label: "api", href: "/_gallery/screens/app" as Route },
        ]}
        status={<Status tone="progress" label="Rolling out" detail="replica 2 of 3" size="md" />}
        meta={
          <>
            <Ref>dpl_k2m9x1</Ref>
            <span>
              <span className="mono">9c1e4b2</span> Raise worker concurrency to 8
            </span>
            <span>Started by tomasz 3 min ago</span>
          </>
        }
        actions={<Button>Cancel Deploy</Button>}
      />
      <Notice
        title="Static mock"
        action={
          <Button size="sm" onClick={() => setStreaming((value) => !value)}>
            {streaming ? "Stop Sample Output" : "Stream Sample Output"}
          </Button>
        }
      >
        {SAMPLE_NOTE}
      </Notice>
      <DeployStages
        label="Deploy #1483 stages"
        stages={[
          { name: "Queued", tone: "success", duration: "0:01" },
          { name: "Build", tone: "success", duration: "1:52" },
          { name: "Push", tone: "success", duration: "0:19" },
          { name: "Roll out", tone: "progress", duration: "0:41" },
          { name: "Healthy", tone: "idle" },
        ]}
      />
      <LogViewer label="Output of deploy #1483" lines={lines} height="min(36rem, 70dvh)" />
    </div>
  )
}
