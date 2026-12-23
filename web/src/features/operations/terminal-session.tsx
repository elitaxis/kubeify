"use client"

import "@xterm/xterm/css/xterm.css"
import type { FitAddon } from "@xterm/addon-fit"
import type { Terminal } from "@xterm/xterm"
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Tag } from "@/components/ui/tag"
import type { StatusTone } from "@/components/ui/status"
import { TerminalFrame } from "@/components/ui/terminal-frame"
import { errorMessage } from "@/lib/api/messages"
import type { TerminalServerMessage } from "@/lib/api/types"
import styles from "./operations.module.css"

type Phase = "idle" | "connecting" | "open" | "closed" | "error"

// xterm draws on a canvas, so it takes concrete colors; these follow the page's tokens and theme.
function themeFrom(element: HTMLElement) {
  const css = getComputedStyle(element)
  const read = (name: string) => css.getPropertyValue(name).trim()
  return {
    background: read("--color-surface") || "#ffffff",
    foreground: read("--color-text") || "#121212",
    cursor: read("--color-text") || "#121212",
    cursorAccent: read("--color-surface") || "#ffffff",
    selectionBackground: read("--color-selection") || "#e2e2de",
  }
}

// One xterm.js instance mounted into the frame's host, sized to it, themed from the tokens.
function useXterm(host: HTMLDivElement | null, readOnly = false) {
  const [term, setTerm] = useState<{ terminal: Terminal; fit: FitAddon } | null>(null)
  useEffect(() => {
    if (!host) return
    let disposed = false
    let created: Terminal | null = null
    let observer: ResizeObserver | null = null
    let media: MediaQueryList | null = null
    const retheme = () => {
      if (created) created.options.theme = themeFrom(host)
    }
    void (async () => {
      const [{ Terminal }, { FitAddon }] = await Promise.all([import("@xterm/xterm"), import("@xterm/addon-fit")])
      if (disposed) return
      const fonts = getComputedStyle(host).fontFamily
      const terminal = new Terminal({
        fontFamily: fonts,
        fontSize: 12,
        lineHeight: 1.25,
        cursorBlink: !window.matchMedia("(prefers-reduced-motion: reduce)").matches,
        theme: themeFrom(host),
        scrollback: 5000,
        allowProposedApi: false,
        disableStdin: readOnly,
      })
      const fit = new FitAddon()
      terminal.loadAddon(fit)
      terminal.open(host)
      fit.fit()
      created = terminal
      observer = new ResizeObserver(() => {
        try {
          fit.fit()
        } catch {
          // The host can be hidden mid-resize (tab switch); the next resize fits it.
        }
      })
      observer.observe(host)
      media = window.matchMedia("(prefers-color-scheme: dark)")
      media.addEventListener("change", retheme)
      setTerm({ terminal, fit })
    })()
    const schemeObserver = new MutationObserver(retheme)
    schemeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-color-scheme"] })
    return () => {
      disposed = true
      observer?.disconnect()
      schemeObserver.disconnect()
      media?.removeEventListener("change", retheme)
      created?.dispose()
      setTerm(null)
    }
  }, [host, readOnly])
  return term
}

export interface TerminalSessionProps {
  target: readonly string[]
  // Resolves to the WebSocket URL for this size (a host shell asks for a ticket first).
  open: (size: { cols: number; rows: number }) => Promise<string>
  connectLabel: string
  // Shown instead of the connect button when the person can't open it.
  disabledReason?: string
  // One line under the frame: who sees it, when it ends.
  footnote?: ReactNode
  height?: string
  autoConnect?: boolean
}

// A live shell over the terminal WebSocket: binary frames carry bytes both ways, JSON text frames carry
// resize/close (client) and opened/closed/error (server). See docs/api.md, "Terminals".
export function TerminalSession({ target, open, connectLabel, disabledReason, footnote, height = "clamp(18rem, 60vh, 40rem)", autoConnect = false }: TerminalSessionProps) {
  const [host, setHost] = useState<HTMLDivElement | null>(null)
  const term = useXterm(host)
  const socket = useRef<WebSocket | null>(null)
  const [phase, setPhase] = useState<Phase>("idle")
  const [message, setMessage] = useState<string | null>(null)
  const [recorded, setRecorded] = useState(false)
  const started = useRef(false)

  const connect = async () => {
    if (!term || socket.current) return
    const { terminal, fit } = term
    fit.fit()
    setPhase("connecting")
    setMessage(null)
    setRecorded(false)
    let url: string
    try {
      url = await open({ cols: terminal.cols, rows: terminal.rows })
    } catch (caught) {
      setPhase("error")
      setMessage(errorMessage(caught))
      return
    }
    terminal.reset()
    const ws = new WebSocket(url)
    ws.binaryType = "arraybuffer"
    socket.current = ws
    let ended = false
    const encoder = new TextEncoder()
    const input = terminal.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(encoder.encode(data))
    })
    let resizeTimer: number | undefined
    const resize = terminal.onResize(({ cols, rows }) => {
      window.clearTimeout(resizeTimer)
      resizeTimer = window.setTimeout(() => {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "resize", cols, rows }))
      }, 150)
    })
    ws.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer) {
        terminal.write(new Uint8Array(event.data))
        return
      }
      let parsed: TerminalServerMessage
      try {
        parsed = JSON.parse(String(event.data)) as TerminalServerMessage
      } catch {
        return
      }
      if (parsed.type === "opened") {
        setPhase("open")
        setRecorded(parsed.recorded)
        terminal.focus()
      } else if (parsed.type === "closed") {
        ended = true
        terminal.write(`\r\n[process exited${parsed.exit_code !== null && parsed.exit_code !== undefined ? ` with ${parsed.exit_code}` : ""}]\r\n`)
        setPhase("closed")
        setMessage(parsed.reason ? `Session ended: ${parsed.reason}` : "Session ended.")
      } else if (parsed.type === "error") {
        ended = true
        setPhase("error")
        setMessage(parsed.message)
      }
    }
    ws.onclose = (event) => {
      input.dispose()
      resize.dispose()
      window.clearTimeout(resizeTimer)
      socket.current = null
      if (ended) return
      setPhase(event.code === 1000 ? "closed" : "error")
      setMessage(event.code === 1000 ? "Session ended." : "The connection dropped.")
    }
  }

  useEffect(() => {
    if (autoConnect && term && !started.current) {
      started.current = true
      void connect()
    }
    // connect reads the latest props; it only needs to run once the terminal exists.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoConnect, term])

  useEffect(
    () => () => {
      const ws = socket.current
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "close" }))
      ws?.close()
    },
    [],
  )

  const disconnect = () => {
    const ws = socket.current
    if (!ws) return
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "close" }))
    else ws.close()
  }

  const connection: { tone: StatusTone; label: string } =
    phase === "open"
      ? { tone: "success", label: "Connected" }
      : phase === "connecting"
        ? { tone: "progress", label: "Connecting…" }
        : phase === "error"
          ? { tone: "danger", label: "Not connected" }
          : { tone: "idle", label: phase === "closed" ? "Session ended" : "Not connected" }

  return (
    <div className={styles.terminal}>
      <TerminalFrame
        target={target}
        connection={connection}
        height={height}
        note={recorded ? undefined : "Recorded in the audit log"}
        hostRef={setHost}
        actions={
          <>
            {recorded ? <Tag>Recorded</Tag> : null}
            {phase === "open" || phase === "connecting" ? (
              <Button size="sm" variant="ghost" onClick={disconnect} disabled={phase === "connecting"}>
                Disconnect
              </Button>
            ) : disabledReason ? null : (
              <Button size="sm" variant={phase === "idle" ? "primary" : "secondary"} onClick={() => void connect()} disabled={!term}>
                {phase === "idle" ? connectLabel : "Reconnect"}
              </Button>
            )}
          </>
        }
      />
      {disabledReason ? <p className={styles.reason}>{disabledReason}</p> : null}
      {message ? (
        <p className={phase === "error" ? styles.error : styles.note} role={phase === "error" ? "alert" : "status"}>
          {message}
        </p>
      ) : null}
      {footnote ? <p className={styles.note}>{footnote}</p> : null}
    </div>
  )
}

interface CastEvent {
  at: number
  data: string
}

// asciicast v2: a JSON header line, then [seconds, "o" | "i", data] per line. Only output is replayed.
export function parseCast(text: string): { width?: number; height?: number; events: CastEvent[] } {
  const [head, ...rest] = text.split("\n")
  let width: number | undefined
  let height: number | undefined
  try {
    const header = JSON.parse(head ?? "{}") as { width?: number; height?: number }
    width = header.width
    height = header.height
  } catch {
    // A missing header still replays.
  }
  const events: CastEvent[] = []
  for (const line of rest) {
    if (!line.trim()) continue
    try {
      const [at, kind, data] = JSON.parse(line) as [number, string, string]
      if (kind === "o") events.push({ at, data })
    } catch {
      // Skip a damaged line.
    }
  }
  return { width, height, events }
}

// Plays back a recorded session (asciicast v2) in a read-only terminal. Long pauses are cut to a second.
export function RecordingPlayer({ cast, target, height = "28rem" }: { cast: string; target: readonly string[]; height?: string }) {
  const [host, setHost] = useState<HTMLDivElement | null>(null)
  const term = useXterm(host, true)
  const [playing, setPlaying] = useState(false)
  const timer = useRef<number | undefined>(undefined)
  const events = useMemo(() => parseCast(cast).events, [cast])

  useEffect(() => {
    if (!term) return
    term.terminal.reset()
    term.terminal.write(events.map((event) => event.data).join(""))
  }, [term, events])

  useEffect(() => () => window.clearTimeout(timer.current), [])

  const play = () => {
    if (!term) return
    window.clearTimeout(timer.current)
    term.terminal.reset()
    setPlaying(true)
    let index = 0
    const step = () => {
      const event = events[index]
      if (!event) {
        setPlaying(false)
        return
      }
      term.terminal.write(event.data)
      index += 1
      const next = events[index]
      const gap = next ? Math.min(1, Math.max(0, next.at - event.at)) : 0
      timer.current = window.setTimeout(step, gap * 1000)
    }
    step()
  }

  return (
    <TerminalFrame
      target={target}
      connection={{ tone: playing ? "progress" : "idle", label: playing ? "Playing" : "Recording" }}
      height={height}
      hostRef={setHost}
      actions={
        <Button size="sm" variant="ghost" onClick={play} disabled={!term || playing}>
          {playing ? "Playing…" : "Replay"}
        </Button>
      }
    />
  )
}
