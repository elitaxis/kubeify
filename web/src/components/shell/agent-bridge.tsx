"use client"

import { useEffect } from "react"

type Agent = ReturnType<typeof import("@ui-sdk/react/agent").createAgent>

let agent: Agent | undefined

// Exposes snapshot/query/act to a browser agent over WebMCP. Steps on anything marked
// data-agent-confirm are refused here; those stay with the person.
// The bridge is loaded only in a browser that offers WebMCP (`document.modelContext.registerTool`):
// without it registration does nothing, so other browsers don't download or run it.
export function AgentBridge() {
  useEffect(() => {
    const context = (document as Document & { modelContext?: { registerTool?: unknown } }).modelContext
    if (typeof context?.registerTool !== "function") return
    let unregister: (() => void) | undefined
    let cancelled = false
    void import("@ui-sdk/react/agent").then(({ createAgent, registerTools }) => {
      if (cancelled) return
      agent ??= createAgent()
      unregister = registerTools(agent, { allow: (step) => !step.confirm })
    })
    return () => {
      cancelled = true
      unregister?.()
    }
  }, [])
  return null
}
