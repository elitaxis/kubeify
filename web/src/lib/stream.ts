"use client"

import { useEffect, useRef, useState } from "react"
import { apiUrl, type ApiRequestInit } from "./api/client"

export type StreamState = "idle" | "connecting" | "open" | "closed" | "error"

// The API's WebSockets live on the same origin as the dashboard (Traefik in production).
export function socketUrl(path: string, query?: ApiRequestInit["query"]): string {
  const { protocol, host } = window.location
  return `${protocol === "https:" ? "wss" : "ws"}://${host}${apiUrl(path, query)}`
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
