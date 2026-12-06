"use client"

import { useCallback, useEffect, useState, useSyncExternalStore } from "react"
import { apiFetch } from "./api/client"

// A small read cache keyed by API path: screens share responses, and mutations
// refresh what they touched with `invalidate("/orgs/…")`.

interface Entry {
  // How many of `listeners` belong to useApiMany batches (which reload their own keys).
  batches: number
  data?: unknown
  error?: unknown
  loading: boolean
  stale: boolean
  updatedAt?: number
  promise?: Promise<void>
  listeners: Set<() => void>
  snapshot: Snapshot<unknown>
}

export interface Snapshot<T> {
  data: T | undefined
  error: unknown
  loading: boolean
  // When the last request succeeded (ms since epoch), for "updated 10 s ago".
  updatedAt?: number
}

const cache = new Map<string, Entry>()
const idle: Snapshot<never> = { data: undefined, error: undefined, loading: false }

function entryFor(key: string): Entry {
  let entry = cache.get(key)
  if (!entry) {
    entry = { batches: 0, loading: false, stale: true, listeners: new Set(), snapshot: { data: undefined, error: undefined, loading: true } }
    cache.set(key, entry)
  }
  return entry
}

function publish(entry: Entry) {
  entry.snapshot = { data: entry.data, error: entry.error, loading: entry.loading, updatedAt: entry.updatedAt }
  for (const listener of entry.listeners) listener()
}

function load(key: string, signal?: AbortSignal): Promise<void> {
  const entry = entryFor(key)
  if (entry.promise) return entry.promise
  entry.loading = true
  entry.stale = false
  publish(entry)
  entry.promise = apiFetch<unknown>(key, signal ? { signal } : undefined)
    .then(
      (data) => {
        entry.data = data
        entry.error = undefined
        entry.updatedAt = Date.now()
      },
      (error: unknown) => {
        if (error instanceof DOMException && error.name === "AbortError") {
          // Cancelled by whoever asked: still needed by the next one who looks.
          entry.stale = true
          return
        }
        entry.error = error
      },
    )
    .finally(() => {
      entry.loading = false
      entry.promise = undefined
      publish(entry)
      if (!entry.stale) return
      if (signal?.aborted) {
        // The batch that asked is gone (its next batch, if any, reloads the key itself); only plain readers
        // still waiting get a fresh request.
        if (entry.listeners.size > entry.batches) void load(key)
      } else if (entry.listeners.size > 0) {
        // Changed while loading (an invalidate): load again under the same signal, so leaving still cancels it.
        void load(key, signal)
      }
    })
  return entry.promise
}

export function apiKey(path: string, query?: Record<string, string | number | boolean | null | undefined>): string {
  if (!query) return path
  const params = new URLSearchParams()
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== "") params.set(name, String(value))
  }
  const search = params.toString()
  return search ? `${path}?${search}` : path
}

export function useApi<T>(key: string | null): Snapshot<T> & { reload: () => Promise<void> } {
  const subscribe = useCallback(
    (listener: () => void) => {
      if (!key) return () => {}
      const entry = entryFor(key)
      entry.listeners.add(listener)
      return () => entry.listeners.delete(listener)
    },
    [key],
  )
  const snapshot = useSyncExternalStore(
    subscribe,
    () => (key ? (entryFor(key).snapshot as Snapshot<T>) : idle),
    () => (key ? { data: undefined, error: undefined, loading: true } : idle),
  )
  useEffect(() => {
    if (!key) return
    const entry = entryFor(key)
    if (entry.stale && !entry.promise) void load(key)
  }, [key])
  const reload = useCallback(() => (key ? load(key) : Promise.resolve()), [key])
  return { ...snapshot, reload }
}

// Many keys at once (one request per resource, say), through the same cache: at most `concurrency` requests
// run together, keys already cached aren't fetched again, an `invalidate()` of one key refetches it, and
// leaving (or changing the keys) aborts what's still in flight. Pass no keys to fetch nothing.
export function useApiMany<T>(keys: readonly string[], { concurrency = 4 }: { concurrency?: number } = {}): ReadonlyMap<string, Snapshot<T>> {
  const joined = keys.join("\n")
  const [, setVersion] = useState(0)
  useEffect(() => {
    const list = joined ? joined.split("\n") : []
    const bump = () => setVersion((value) => value + 1)
    const entries = list.map(entryFor)
    for (const entry of entries) {
      entry.listeners.add(bump)
      entry.batches += 1
    }
    const controller = new AbortController()
    const { signal } = controller
    // Every key passes through the workers, so at most `concurrency` of this batch's requests run at once.
    // A key still loading for an earlier batch (being cancelled) is waited for in its slot, then loaded here
    // under this batch's signal if it still needs it.
    const queue = [...list]
    const worker = async () => {
      while (queue.length > 0 && !signal.aborted) {
        const key = queue.shift()!
        const entry = entryFor(key)
        if (entry.promise) await entry.promise
        if (signal.aborted) return
        if (entry.stale && !entry.promise) await load(key, signal)
        // A reload started while it finished (an invalidate) stays in this slot too.
        while (entry.promise && !signal.aborted) await entry.promise
      }
    }
    for (let i = 0; i < Math.min(concurrency, queue.length); i++) void worker()
    return () => {
      for (const entry of entries) {
        entry.listeners.delete(bump)
        entry.batches -= 1
      }
      controller.abort()
    }
  }, [joined, concurrency])
  const out = new Map<string, Snapshot<T>>()
  for (const key of keys) out.set(key, (cache.get(key)?.snapshot ?? idle) as Snapshot<T>)
  return out
}

// Marks matching entries stale and refetches the ones on screen. A string matches its path and everything under it.
export function invalidate(...matches: (string | ((key: string) => boolean))[]): Promise<void> {
  const pending: Promise<void>[] = []
  for (const [key, entry] of cache) {
    const hit = matches.some((match) =>
      typeof match === "string" ? key === match || key.startsWith(`${match}/`) || key.startsWith(`${match}?`) : match(key),
    )
    if (!hit) continue
    entry.stale = true
    if (entry.listeners.size > 0) pending.push(entry.promise ?? load(key))
  }
  return Promise.all(pending).then(() => undefined)
}

// Replaces a cached value without a request, for responses that already carry the new state.
export function setCached<T>(key: string, data: T): void {
  const entry = entryFor(key)
  entry.data = data
  entry.error = undefined
  entry.stale = false
  entry.updatedAt = Date.now()
  publish(entry)
}

// Refetches `key` every `intervalMs` while the page is visible, and right away when it becomes visible again.
// For state the API doesn't push (server heartbeats); the cached data stays on screen between requests.
export function usePolling(key: string | null, intervalMs: number): void {
  useEffect(() => {
    if (!key) return
    let timer: number | undefined
    const tick = () => {
      window.clearTimeout(timer)
      timer = window.setTimeout(async () => {
        if (document.visibilityState === "visible") await load(key)
        tick()
      }, intervalMs)
    }
    const onVisible = () => {
      if (document.visibilityState === "visible") void load(key)
    }
    tick()
    document.addEventListener("visibilitychange", onVisible)
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener("visibilitychange", onVisible)
    }
  }, [key, intervalMs])
}

const clocks = new Map<number, { now: number; listeners: Set<() => void>; timer?: number }>()

function clockFor(intervalMs: number) {
  let clock = clocks.get(intervalMs)
  if (!clock) {
    clock = { now: Date.now(), listeners: new Set() }
    clocks.set(intervalMs, clock)
  }
  return clock
}

// The current time, refreshed every `intervalMs`, for relative times that should age on screen.
// 0 while server rendering and hydrating, so server and client markup agree; callers can wait for it.
export function useNow(intervalMs = 1000): number {
  const subscribe = useCallback(
    (listener: () => void) => {
      const clock = clockFor(intervalMs)
      clock.listeners.add(listener)
      if (clock.timer === undefined) {
        clock.now = Date.now()
        clock.timer = window.setInterval(() => {
          clock.now = Date.now()
          for (const notify of clock.listeners) notify()
        }, intervalMs)
      }
      return () => {
        clock.listeners.delete(listener)
        if (clock.listeners.size === 0) {
          window.clearInterval(clock.timer)
          clock.timer = undefined
        }
      }
    },
    [intervalMs],
  )
  return useSyncExternalStore(
    subscribe,
    () => clockFor(intervalMs).now,
    () => 0,
  )
}

export function clearCache(): void {
  cache.clear()
}
