"use client"

import { useEffect, useRef, useState } from "react"
import { apiUrl, type ApiRequestInit } from "./api/client"

export type StreamState = "idle" | "connecting" | "open" | "closed" | "error"

// The API's WebSockets live on the same origin as the dashboard (Traefik in production).
export function socketUrl(path: string, query?: ApiRequestInit["query"]): string {
  const { protocol, host } = window.location
  return `${protocol === "https:" ? "wss" : "ws"}://${host}${apiUrl(path, query)}`
}

// How long a hidden tab keeps a stream it can pause (a quick tab switch shouldn't drop and replay it).
const HIDDEN_PAUSE_MS = 30_000

// Whether the document has been hidden for a while: a stream that can catch up on its own (a log's live
// tail, which reconnects with its last lines) closes while nobody can see it.
export function useHiddenAWhile(delayMs = HIDDEN_PAUSE_MS): boolean {
  const [hidden, setHidden] = useState(false)
  useEffect(() => {
    let timer: number | undefined
    const update = () => {
      window.clearTimeout(timer)
      if (document.visibilityState === "hidden") timer = window.setTimeout(() => setHidden(true), delayMs)
      else setHidden(false)
    }
    update()
    document.addEventListener("visibilitychange", update)
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener("visibilitychange", update)
    }
  }, [delayMs])
  return hidden
}

export interface JsonStreamOptions {
  // Reconnect after an unexpected drop (not after a normal 1000 close), backing off up to 15 s.
  reconnect?: boolean
}

// A JSON text-frame stream (logs, deployment events). `url` null keeps it closed.
export function useJsonStream<T>(url: string | null, onMessage: (message: T) => void, { reconnect = false }: JsonStreamOptions = {}): StreamState {
  const [state, setState] = useState<StreamState>("idle")
  const handler = useRef(onMessage)
  useEffect(() => {
    handler.current = onMessage
  })

  useEffect(() => {
    if (!url) return
    let socket: WebSocket | null = null
    let timer: number | undefined
    let attempt = 0
    let stopped = false

    const connect = () => {
      setState("connecting")
      socket = new WebSocket(url)
      socket.onopen = () => {
        attempt = 0
        setState("open")
      }
      socket.onmessage = (event) => {
        if (typeof event.data !== "string") return
        try {
          handler.current(JSON.parse(event.data) as T)
        } catch {
          // A frame we can't read is skipped; the next snapshot catches up.
        }
      }
      socket.onclose = (event) => {
        if (stopped) return
        if (event.code === 1000 || !reconnect) {
          setState(event.code === 1000 ? "closed" : "error")
          return
        }
        setState("error")
        attempt += 1
        timer = window.setTimeout(connect, Math.min(15_000, 1000 * 2 ** Math.min(attempt, 4)))
      }
    }
    connect()
    return () => {
      stopped = true
      window.clearTimeout(timer)
      socket?.close()
    }
  }, [url, reconnect])

  return url ? state : "idle"
}

interface SharedStream {
  socket: WebSocket | null
  state: StreamState
  listeners: Set<(message: unknown) => void>
  states: Set<(state: StreamState) => void>
  // The last snapshot-type frame, replayed to listeners that join late (the server sends it on connect).
  last?: unknown
  // Frames a late joiner still needs in full (log lines), replayed after the snapshot.
  history: unknown[]
  // Pending close after the last listener left; a quick remount (a tab switch) keeps the socket.
  closeTimer?: number
}

const LINGER_MS = 1000
const HISTORY_LIMIT = 5000

const shared = new Map<string, SharedStream>()

function setShared(url: string, stream: SharedStream, state: StreamState) {
  stream.state = state
  for (const notify of stream.states) notify(state)
  if (state === "closed" || state === "error") shared.delete(url)
}

// One WebSocket per URL for every component that follows it (a canvas tile and the panel's deploy view
// follow the same deployment). The socket closes when the last listener leaves.
export function useSharedJsonStream<T>(
  url: string | null,
  onMessage: (message: T) => void,
  { isSnapshot = () => false, keep = () => false }: { isSnapshot?: (message: T) => boolean; keep?: (message: T) => boolean } = {},
): StreamState {
  const [state, setState] = useState<StreamState>("idle")
  const handler = useRef(onMessage)
  const snapshot = useRef(isSnapshot)
  const kept = useRef(keep)
  useEffect(() => {
    handler.current = onMessage
    snapshot.current = isSnapshot
    kept.current = keep
  })

  useEffect(() => {
    if (!url) return
    let stream = shared.get(url)
    if (!stream) {
      const created: SharedStream = { socket: null, state: "connecting", listeners: new Set(), states: new Set(), history: [] }
      stream = created
      shared.set(url, created)
      const socket = new WebSocket(url)
      created.socket = socket
      socket.onopen = () => setShared(url, created, "open")
      socket.onmessage = (event) => {
        if (typeof event.data !== "string") return
        let message: unknown
        try {
          message = JSON.parse(event.data)
        } catch {
          return
        }
        if (snapshot.current(message as T)) created.last = message
        else if (kept.current(message as T)) {
          created.history.push(message)
          if (created.history.length > HISTORY_LIMIT) created.history.splice(0, created.history.length - HISTORY_LIMIT)
        }
        for (const listener of created.listeners) listener(message)
      }
      socket.onclose = (event) => {
        if (shared.get(url) !== created) return
        setShared(url, created, event.code === 1000 ? "closed" : "error")
      }
    }
    const current = stream
    window.clearTimeout(current.closeTimer)
    const listener = (message: unknown) => handler.current(message as T)
    current.listeners.add(listener)
    current.states.add(setState)
    // Joining a stream that's already open: take its state, the last snapshot and the kept frames (every
    // log line so far) after this commit, so nothing that arrived before joining is missing.
    let active = true
    const backlog = [...(current.last !== undefined ? [current.last] : []), ...current.history]
    queueMicrotask(() => {
      if (!active) return
      setState(current.state)
      for (const message of backlog) listener(message)
    })
    return () => {
      active = false
      current.listeners.delete(listener)
      current.states.delete(setState)
      if (current.listeners.size === 0) {
        current.closeTimer = window.setTimeout(() => {
          if (current.listeners.size > 0) return
          if (shared.get(url) === current) shared.delete(url)
          current.socket?.close()
        }, LINGER_MS)
      }
    }
  }, [url])

  return url ? state : "idle"
}

// Deploy events (`/deployments/{id}/events`), shared by everything that shows that deploy.
export function useDeploymentEvents<T extends { type: string }>(deploymentId: string | null, onMessage: (message: T) => void): StreamState {
  return useSharedJsonStream<T>(deploymentId ? socketUrl(`/deployments/${deploymentId}/events`) : null, onMessage, {
    isSnapshot: (message) => message.type === "snapshot",
    keep: (message) => message.type === "logs",
  })
}
