"use client"

import { useEffect, useState } from "react"
import { Copyable } from "@/components/ui/copyable"
import { DetailList } from "@/components/ui/detail-list"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Button } from "@/components/ui/button"
import { typedApi } from "@/lib/api"

type Version = { version: string; api_version: string; git_commit: string; build_date: string }
type State = { kind: "loading" } | { kind: "ready"; data: Version } | { kind: "error" }

const dateFormat = new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeZone: "UTC" })

function formatBuildDate(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : `${dateFormat.format(date)} (UTC)`
}

export function InstanceAbout() {
  const [state, setState] = useState<State>({ kind: "loading" })
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    typedApi
      .GET("/api/v1/version", { signal: controller.signal })
      .then(({ data }) => setState(data ? { kind: "ready", data } : { kind: "error" }))
      .catch(() => {
        if (!controller.signal.aborted) setState({ kind: "error" })
      })
    return () => controller.abort()
  }, [attempt])

  if (state.kind === "loading") return <SkeletonLines lines={4} label="Loading instance details…" />
  if (state.kind === "error") {
    return (
      <Notice
        tone="danger"
        title="Couldn’t reach the Kubeify API"
        action={
          <Button
            size="sm"
            onClick={() => {
              setState({ kind: "loading" })
              setAttempt((n) => n + 1)
            }}
          >
            Try again
          </Button>
        }
      >
        The server may be restarting. Check that <code>kubeify-server</code> is running, then try again.
      </Notice>
    )
  }
  const { data } = state
  return (
    <DetailList
      label="Instance details"
      items={[
        { term: "Server version", value: <span className="mono">{data.version}</span> },
        { term: "API", value: <span className="mono">{data.api_version}</span> },
        { term: "Commit", value: <Copyable value={data.git_commit} display={data.git_commit.slice(0, 12)} label="commit" /> },
        { term: "Built", value: formatBuildDate(data.build_date) },
      ]}
    />
  )
}
