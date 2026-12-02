"use client"

import { createAgent, registerTools } from "@ui-sdk/react/agent"
import { useEffect } from "react"

let agent: ReturnType<typeof createAgent> | undefined

// Exposes snapshot/query/act to a browser agent over WebMCP. Steps on anything marked
// data-agent-confirm are refused here; those stay with the person.
export function AgentBridge() {
  useEffect(() => {
    agent ??= createAgent()
    return registerTools(agent, { allow: (step) => !step.confirm })
  }, [])
  return null
}
