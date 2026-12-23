"use client"

import { useEffect, useState } from "react"
import { Status, StatusDot, type StatusTone } from "@/components/ui/status"
import { API_BASE } from "@/lib/api"

type Health = "checking" | "ok" | "unreachable"

const POLL_MS = 30_000

const view: Record<Health, { tone: StatusTone; label: string }> = {
  checking: { tone: "idle", label: "Checking the connection…" },
  ok: { tone: "success", label: "Connected to Kubeify" },
  unreachable: { tone: "danger", label: "Can’t reach Kubeify" },
}

async function probe(signal: AbortSignal): Promise<Health> {
  try {
    const response = await fetch(`${API_BASE}/health`, {
      credentials: "include",
      cache: "no-store",
      headers: { Accept: "application/json" },
      signal,
    })
    return response.ok ? "ok" : "unreachable"
  } catch (error) {
    if (signal.aborted) throw error
    return "unreachable"
  }
}

// `quiet` (the sidebar): says nothing while Kubeify answers, and "Can’t reach Kubeify" when it stops (the dot alone on
// the rail, the words kept for screen readers in `textClassName`). The live region is always there, so the change
// is announced.
export function ApiStatus({ className, quiet = false, textClassName }: { className?: string; quiet?: boolean; textClassName?: string }) {
  const [health, setHealth] = useState<Health>("checking")

  useEffect(() => {
    let controller = new AbortController()
    let timer: number | undefined

    const check = () => {
      controller.abort()
      controller = new AbortController()
      probe(controller.signal).then(setHealth, () => {})
    }
    const schedule = () => {
      window.clearInterval(timer)
      if (document.visibilityState === "visible") {
        check()
        timer = window.setInterval(check, POLL_MS)
      }
    }

    schedule()
    document.addEventListener("visibilitychange", schedule)
    return () => {
      controller.abort()
      window.clearInterval(timer)
      document.removeEventListener("visibilitychange", schedule)
    }
  }, [])

  const { tone, label } = view[health]
  if (quiet) {
    return (
      <div role="status" className={className} data-api-health={health}>
        {health === "unreachable" ? (
          <>
            <StatusDot tone={tone} />
            <span className={textClassName}>{label}</span>
          </>
        ) : null}
      </div>
    )
  }
  return <Status tone={tone} label={label} live className={className} />
}
