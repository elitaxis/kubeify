"use client"

import { createStickToBottom, createVirtualizer } from "@ui-sdk/core"
import { Input } from "@ui-sdk/react/input"
import { Switch, SwitchThumb } from "@ui-sdk/react/switch"
import { Check, ChevronDown, ChevronUp, Copy, Download, Search } from "lucide-react"
import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties, type ReactNode } from "react"
import { Button } from "./button"
import { useCopy } from "./copyable"
import { StatusDot } from "./status"
import forms from "./forms.module.css"
import styles from "./log-viewer.module.css"

export type LogLevel = "info" | "warn" | "error" | "debug"

export interface LogLine {
  id: string
  time: number
  level: LogLevel
  text: string
}

const LINE_HEIGHT = 20
const timeFormat = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  fractionalSecondDigits: 3,
  hour12: false,
  timeZone: "UTC",
})

const spokenLevel: Record<LogLevel, string> = { info: "", debug: "", warn: "Warning: ", error: "Error: " }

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

// Warning and error counts that follow a growing log without rescanning it: when the new array is the old one
// with lines added at the end (and maybe some dropped from the front, by a viewer's line cap), only those lines
// are counted. Anything else (a new filter, a reload) counts from scratch.
function levelTally() {
  let seen: readonly LogLine[] = []
  let warnings = 0
  let errors = 0
  const add = (line: LogLine, by: number) => {
    if (line.level === "warn") warnings += by
    else if (line.level === "error") errors += by
  }
  return (lines: readonly LogLine[]) => {
    const dropped = seen.length && lines.length ? (lines[0] === seen[0] ? 0 : seen.indexOf(lines[0]!)) : -1
    const kept = dropped >= 0 ? seen.length - dropped : 0
    if (dropped >= 0 && kept <= lines.length && lines[kept - 1] === seen[seen.length - 1]) {
      for (let index = 0; index < dropped; index += 1) add(seen[index]!, -1)
      for (let index = kept; index < lines.length; index += 1) add(lines[index]!, 1)
    } else {
      warnings = 0
      errors = 0
      for (const line of lines) add(line, 1)
    }
    seen = lines
    return { warnings, errors }
  }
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

function plainText(lines: readonly LogLine[]) {
  return lines.map((line) => `${new Date(line.time).toISOString()} ${line.level.toUpperCase()} ${line.text}`).join("\n")
}

export interface LogViewerProps {
  label: string
  lines: readonly LogLine[]
  height?: string
  // The footer's left side: where the lines come from. With `live`, a pulsing dot says it's still streaming.
  status?: string
  live?: boolean
  // File name for Download, without extension.
  fileName?: string
  // Takes the built-in search's place, for a page that filters on the server instead (the Logs tab), so there is
  // one search box; `highlight` then marks that filter's text in the lines.
  toolbar?: ReactNode
  highlight?: string
}

// Monospace, virtualized, searchable, and follows new lines until you scroll up to read.
export function LogViewer({ label, lines, height, status, live = false, fileName = "log", toolbar, highlight: mark }: LogViewerProps) {
  const scroller = useRef<HTMLDivElement>(null)
  const [{ virtual, set }] = useState(logSource)
  const [stick] = useState(() => createStickToBottom({ threshold: 32 }))
  const [query, setQuery] = useState("")
  const [current, setCurrent] = useState(0)
  const { copied, copy } = useCopy()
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
  const search = !toolbar
  const needle = (search ? query : (mark ?? "")).trim().toLowerCase()
  const matches = useMemo(
    () => (search && needle ? lines.flatMap((line, index) => (line.text.toLowerCase().includes(needle) ? [index] : [])) : []),
    [lines, needle, search],
  )
  const [tally] = useState(levelTally)
  const { warnings, errors } = useMemo(() => tally(lines), [lines, tally])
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

  const download = () => {
    const url = URL.createObjectURL(new Blob([plainText(lines)], { type: "text/plain" }))
    const link = document.createElement("a")
    link.href = url
    link.download = `${fileName}.txt`
    link.click()
    URL.revokeObjectURL(url)
  }

  const counts = [
    `${lines.length.toLocaleString("en-US")} ${lines.length === 1 ? "line" : "lines"}`,
    warnings ? `${warnings.toLocaleString("en-US")} ${warnings === 1 ? "warning" : "warnings"}` : null,
    errors ? `${errors.toLocaleString("en-US")} ${errors === 1 ? "error" : "errors"}` : null,
  ]
    .filter(Boolean)
    .join(" · ")

  const style = height ? ({ "--log-height": height } as CSSProperties) : undefined
  return (
    <div className={styles.viewer} style={style}>
      <div className={styles.toolbar} data-custom={toolbar ? "" : undefined}>
        {toolbar ? <div className={styles.custom}>{toolbar}</div> : null}
        {search ? (
          <>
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
                placeholder="Search log"
                spellCheck={false}
                autoComplete="off"
                name="log-search"
              />
            </label>
            <span className={styles.matches} aria-live="polite">
              {needle ? (matches.length ? `${active + 1} of ${matches.length}` : "No matches") : ""}
            </span>
            {needle ? (
              <span className={styles.stepper}>
                <Button variant="ghost" size="sm" iconOnly aria-label="Previous match" disabled={!matches.length} onClick={() => jump(-1)}>
                  <ChevronUp aria-hidden="true" />
                </Button>
                <Button variant="ghost" size="sm" iconOnly aria-label="Next match" disabled={!matches.length} onClick={() => jump(1)}>
                  <ChevronDown aria-hidden="true" />
                </Button>
              </span>
            ) : null}
          </>
        ) : null}
        <span className={styles.end}>
          <label className={styles.follow}>
            <Switch
              className={forms.switch}
              checked={following}
              onCheckedChange={(checked: boolean) => {
                if (checked) stick.scrollToBottom()
                else stick.release()
              }}
            >
              <SwitchThumb className={forms.thumb} />
            </Switch>
            <span className={styles.followLabel}>Follow</span>
          </label>
          <Button variant="ghost" size="sm" iconOnly aria-label={copied ? "Log copied" : "Copy log"} onClick={() => copy(plainText(lines))} className={styles.hideNarrow}>
            {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
          </Button>
          <Button variant="ghost" size="sm" iconOnly aria-label="Download log" onClick={download}>
            <Download aria-hidden="true" />
          </Button>
        </span>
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
                <span className={styles.text}>
                  {spokenLevel[line.level] ? <span className="visually-hidden">{spokenLevel[line.level]}</span> : null}
                  {highlight(line.text, needle)}
                </span>
              </div>
            )
          })}
        </div>
      </div>
      <div className={styles.status}>
        {live ? <StatusDot tone="progress" /> : null}
        <span>{status ?? "Times in UTC"}</span>
        <span className={styles.counts}>{counts}</span>
      </div>
    </div>
  )
}
