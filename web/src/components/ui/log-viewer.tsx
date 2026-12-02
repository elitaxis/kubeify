"use client"

import { createStickToBottom, createVirtualizer } from "@ui-sdk/core"
import { Input } from "@ui-sdk/react/input"
import { Toggle } from "@ui-sdk/react/toggle"
import { ArrowDownToLine, ChevronDown, ChevronUp, Search } from "lucide-react"
import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties } from "react"
import { Button } from "./button"
import styles from "./log-viewer.module.css"

export type LogLevel = "info" | "warn" | "error" | "debug"

export interface LogLine {
  id: string
  time: number
  level: LogLevel
  text: string
}

const LINE_HEIGHT = 22
const timeFormat = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  fractionalSecondDigits: 3,
  hour12: false,
  timeZone: "UTC",
})

function logSource() {
  let lines: readonly LogLine[] = []
  const virtual = createVirtualizer({
    count: () => lines.length,
    estimate: () => LINE_HEIGHT,
    key: (index) => lines[index]?.id ?? String(index),
    overscan: 12,
  })
  return { virtual, set: (next: readonly LogLine[]) => void (lines = next) }
}

function highlight(text: string, query: string) {
  if (!query) return text
  const lower = text.toLowerCase()
  const parts: (string | { match: string; at: number })[] = []
  let from = 0
  let at = lower.indexOf(query)
  while (at !== -1) {
    if (at > from) parts.push(text.slice(from, at))
    parts.push({ match: text.slice(at, at + query.length), at })
    from = at + query.length
    at = lower.indexOf(query, from)
  }
  if (from < text.length) parts.push(text.slice(from))
  return parts.map((part) => (typeof part === "string" ? part : <mark key={part.at}>{part.match}</mark>))
}

export interface LogViewerProps {
  label: string
  lines: readonly LogLine[]
  height?: string
  status?: string
}

// Monospace, virtualized, searchable, and follows new lines until you scroll up to read.
export function LogViewer({ label, lines, height, status }: LogViewerProps) {
  const scroller = useRef<HTMLDivElement>(null)
  const [{ virtual, set }] = useState(logSource)
  const [stick] = useState(() => createStickToBottom({ threshold: 32 }))
  const [query, setQuery] = useState("")
  const [current, setCurrent] = useState(0)
  const following = useSyncExternalStore(
    stick.subscribe,
    () => stick.get().following,
    () => true,
  )

  useLayoutEffect(() => {
    set(lines)
    virtual.refresh()
  }, [lines, set, virtual])

  useEffect(() => {
    const el = scroller.current
    if (!el) return
    const offVirtual = virtual.connect(el)
    const offStick = stick.connect(el)
    return () => {
      offVirtual()
      offStick()
    }
  }, [virtual, stick])

  const items = useSyncExternalStore(virtual.subscribe, () => virtual.items(), () => [])
  const needle = query.trim().toLowerCase()
  const matches = useMemo(
    () => (needle ? lines.flatMap((line, index) => (line.text.toLowerCase().includes(needle) ? [index] : [])) : []),
    [lines, needle],
  )
  const active = matches.length > 0 ? Math.min(current, matches.length - 1) : -1
  const activeIndex = active >= 0 ? matches[active] : undefined

  const jump = (step: number) => {
    if (matches.length === 0) return
    const next = (active + step + matches.length) % matches.length
    setCurrent(next)
    stick.release()
    const target = matches[next]
    if (target !== undefined) virtual.scrollToIndex(target, { align: "center" })
  }

  const style = height ? ({ "--log-height": height } as CSSProperties) : undefined
  return (
    <div className={styles.viewer} style={style}>
      <div className={styles.toolbar}>
        <label className={styles.search}>
          <span className="visually-hidden">Search {label}</span>
          <Search aria-hidden="true" />
          <Input
            className={styles.searchInput}
            type="search"
            value={query}
            onValueChange={(value: string) => {
              setQuery(value)
              setCurrent(0)
            }}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault()
                jump(event.shiftKey ? -1 : 1)
              }
            }}
            placeholder="Search lines…"
            spellCheck={false}
            autoComplete="off"
            name="log-search"
          />
        </label>
        <span className={styles.matches} aria-live="polite">
          {needle ? (matches.length ? `${active + 1} of ${matches.length}` : "No matches") : ""}
        </span>
        <Button variant="ghost" size="sm" iconOnly aria-label="Previous match" disabled={!matches.length} onClick={() => jump(-1)}>
          <ChevronUp aria-hidden="true" />
        </Button>
        <Button variant="ghost" size="sm" iconOnly aria-label="Next match" disabled={!matches.length} onClick={() => jump(1)}>
          <ChevronDown aria-hidden="true" />
        </Button>
        <span className={styles.spacer} />
        <Toggle
          className={styles.follow}
          pressed={following}
          onPressedChange={(pressed: boolean) => {
            if (pressed) stick.scrollToBottom()
            else stick.release()
          }}
        >
          <ArrowDownToLine aria-hidden="true" />
          Follow
        </Toggle>
      </div>
      <div ref={scroller} className={styles.scroller} tabIndex={0} role="region" aria-label={label}>
        <div className={styles.canvas} style={{ height: virtual.size() }}>
          {items.map((item) => {
            const line = lines[item.index]
            if (!line) return null
            return (
              <div
                key={line.id}
                className={styles.line}
                data-level={line.level}
                data-current={item.index === activeIndex || undefined}
                style={{ top: item.start }}
              >
                <span className={styles.number} aria-hidden="true">
                  {item.index + 1}
                </span>
                <time className={styles.time} dateTime={new Date(line.time).toISOString()}>
                  {timeFormat.format(line.time)}
                </time>
                <span className={styles.level}>{line.level.toUpperCase()}</span>
                <span className={styles.text}>{highlight(line.text, needle)}</span>
              </div>
            )
          })}
        </div>
      </div>
      <div className={styles.status}>
        <span>{status ?? `${lines.length.toLocaleString("en-US")} lines · times in UTC`}</span>
        <span>{following ? "Following new lines" : "Paused, scroll to the end or press Follow"}</span>
      </div>
    </div>
  )
}
