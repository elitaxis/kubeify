"use client"

import { ChevronRight } from "lucide-react"
import { Component, lazy, memo, type ReactNode, Suspense } from "react"
import { StatusDot, type Tone } from "@/components/ui/status"
import type { ChatToolCall } from "@/lib/api"
import styles from "./chat.module.css"

// The Markdown renderer and highlighter load with the first reply, not with the dashboard.
const Markdown = lazy(() => import("./markdown"))

// A reply the Markdown pipeline cannot render (pathological nesting overflows its stack) shows as plain
// text instead of taking the whole conversation down, for every reader who opens it.
class MarkdownBoundary extends Component<{ fallback: ReactNode; children: ReactNode }, { failed: boolean }> {
  override state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  override render() {
    return this.state.failed ? this.props.fallback : this.props.children
  }
}

// One reply's Markdown, parsed and highlighted again only when its text changes (the boundary resets then).
export const AssistantText = memo(function AssistantText({ content }: { content: string }) {
  const plain = <p className={styles.plain}>{content}</p>
  return (
    <MarkdownBoundary key={content} fallback={plain}>
      <Suspense fallback={plain}>
        <Markdown>{content}</Markdown>
      </Suspense>
    </MarkdownBoundary>
  )
})

const TOOL_LABELS: Record<string, string> = {
  list_projects: "Listed projects",
  list_resources: "Listed resources",
  get_resource: "Read a resource",
  list_deployments: "Listed deployments",
  get_deployment_log: "Read a deployment log",
  get_resource_logs: "Read container logs",
  list_domains: "Listed domains",
  list_backups: "Listed backups",
  list_attention: "Checked what needs attention",
  list_servers: "Listed servers",
  get_server: "Read a server",
  propose_action: "Proposed an action",
}

const STATUS: Record<ChatToolCall["status"], { tone: Tone; label: string }> = {
  ok: { tone: "success", label: "Done" },
  refused: { tone: "warning", label: "Refused" },
  error: { tone: "danger", label: "Failed" },
}

function duration(ms: number) {
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(ms < 10_000 ? 1 : 0)} s`
}

function pretty(json: string) {
  if (!json) return ""
  try {
    return JSON.stringify(JSON.parse(json), null, 2)
  } catch {
    return json
  }
}

// Arguments in one line: `resource_id: 0193…, lines: 50`.
function argSummary(json: string) {
  try {
    const value: unknown = JSON.parse(json)
    if (!value || typeof value !== "object" || Array.isArray(value)) return ""
    return Object.entries(value)
      .map(([key, v]) => `${key}: ${typeof v === "string" ? v : JSON.stringify(v)}`)
      .join(", ")
  } catch {
    return ""
  }
}

function ToolCall({ call }: { call: ChatToolCall }) {
  const status = STATUS[call.status] ?? STATUS.error
  const args = argSummary(call.arguments)
  return (
    <li>
      <details className={styles.call}>
        <summary>
          <ChevronRight aria-hidden="true" className={styles.chevron} />
          <span className={styles.callName}>
            <span>{TOOL_LABELS[call.name] ?? "Called a tool"}</span>
            <code translate="no">{call.name}</code>
          </span>
          <span className={styles.callArgs} translate="no">{args}</span>
          <span className={styles.callMeta}>
            <StatusDot tone={status.tone} />
            <span>{status.label}</span>
            <span aria-hidden="true">·</span>
            <span className="mono">{duration(call.duration_ms)}</span>
          </span>
        </summary>
        <div className={styles.callBody}>
          {call.arguments ? (
            <>
              <p className={styles.callLabel}>Arguments</p>
              <pre className={styles.json} tabIndex={0}>{pretty(call.arguments)}</pre>
            </>
          ) : null}
          <p className={styles.callLabel}>Result{call.truncated ? " (shortened)" : ""}</p>
          <pre className={styles.json} tabIndex={0}>{call.result || "(not kept)"}</pre>
        </div>
      </details>
    </li>
  )
}

// "Used 3 tools", collapsed by default, like the tool steps in ChatGPT and Claude.
export function ToolTrace({ calls }: { calls: readonly ChatToolCall[] }) {
  if (!calls.length) return null
  const problems = calls.filter((call) => call.status !== "ok").length
  const total = calls.reduce((sum, call) => sum + call.duration_ms, 0)
  return (
    <details className={styles.disclosure}>
      <summary>
        <ChevronRight aria-hidden="true" className={styles.chevron} />
        <span className={styles.disclosureTitle}>{calls.length === 1 ? "Used 1 tool" : `Used ${calls.length} tools`}</span>
        <span className={styles.disclosureMeta}>
          {problems ? `${problems} refused or failed · ` : ""}
          {duration(total)}
        </span>
      </summary>
      <ol className={styles.calls}>
        {calls.map((call, index) => <ToolCall key={index} call={call} />)}
      </ol>
    </details>
  )
}

export function Thinking({ text }: { text: string }) {
  const words = text.trim().split(/\s+/).length
  return (
    <details className={styles.disclosure}>
      <summary>
        <ChevronRight aria-hidden="true" className={styles.chevron} />
        <span className={styles.disclosureTitle}>Thinking</span>
        <span className={styles.disclosureMeta}>{words === 1 ? "1 word" : `${words.toLocaleString()} words`}</span>
      </summary>
      <p className={styles.thinking}>{text}</p>
    </details>
  )
}
