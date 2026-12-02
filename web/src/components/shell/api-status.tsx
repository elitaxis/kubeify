"use client"

import { useEffect, useState } from "react"
import { Status, type StatusTone } from "@/components/ui/status"
import { API_BASE } from "@/lib/api"

type Health = "checking" | "ok" | "unreachable"

const POLL_MS = 30_000

const view: Record<Health, { tone: StatusTone; label: string }> = {
  checking: { tone: "idle", label: "Checking API…" },
  ok: { tone: "success", label: "API connected" },
  unreachable: { tone: "danger", label: "API unreachable" },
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

export function ApiStatus({ className }: { className?: string }) {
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
  return <Status tone={tone} label={label} live className={className} />
}
