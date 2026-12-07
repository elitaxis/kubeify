"use client"

import { useCallback, useEffect, useState, useSyncExternalStore } from "react"
import { apiFetch } from "./api/client"

// A small read cache keyed by API path: screens share responses, and mutations
// refresh what they touched with `invalidate("/orgs/…")`.

// A useApiMany batch: its keys load in at most `concurrency` slots, under its signal.
interface Batch {
  signal: AbortSignal
  enqueue: (key: string) => Promise<void>
}

interface Entry {
  // The useApiMany batches that own this key; while one is live, every request for the key goes through it.
  owners: Set<Batch>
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
    entry = { owners: new Set(), loading: false, stale: true, listeners: new Set(), snapshot: { data: undefined, error: undefined, loading: true } }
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
      // Still stale (changed while loading, or cancelled): ask again, through the owning batch if there is one.
      if (entry.stale && entry.listeners.size > 0) void request(key)
    })
  return entry.promise
}

function liveOwner(entry: Entry): Batch | undefined {
  for (const batch of entry.owners) if (!batch.signal.aborted) return batch
  return undefined
}

// Every request for a key goes through here: a key a live useApiMany batch owns loads in that batch's slots
// and under its signal (an invalidate, a useApi reader, polling, a reload after a change); any other directly.
// A request means "fetch now": the entry is marked stale first, so a key whose last load failed (which
// leaves it fresh, with its error) is fetched again, directly or in its batch's slot. A request already in
// flight is the fetch, so the key isn't marked again (and isn't fetched twice).
function request(key: string): Promise<void> {
  const entry = entryFor(key)
  if (!entry.promise) entry.stale = true
  const owner = liveOwner(entry)
  return owner ? owner.enqueue(key) : load(key)
}

function createBatch(signal: AbortSignal, concurrency: number): Batch {
  const queue: string[] = []
  const waiting = new Map<string, { promise: Promise<void>; resolve: () => void }>()
  let running = 0
  const run = async (key: string) => {
    const entry = entryFor(key)
    // A request already in flight for the key (an earlier batch's, being cancelled, or a plain reader's)
    // takes this slot until it settles.
    while (entry.promise && !signal.aborted) await entry.promise
    if (!signal.aborted && entry.stale) await load(key, signal)
  }
  const pump = () => {
    while (running < concurrency && queue.length > 0 && !signal.aborted) {
      const key = queue.shift()!
      const done = waiting.get(key)
      waiting.delete(key)
      running += 1
      void run(key).finally(() => {
        running -= 1
        done?.resolve()
        pump()
      })
    }
  }
  signal.addEventListener("abort", () => {
    queue.length = 0
    for (const { resolve } of waiting.values()) resolve()
    waiting.clear()
  })
  return {
    signal,
    enqueue: (key) => {
      if (signal.aborted) return load(key)
      let wait = waiting.get(key)
      if (!wait) {
        let resolve: () => void = () => {}
        const promise = new Promise<void>((done) => (resolve = done))
        wait = { promise, resolve }
        waiting.set(key, wait)
        queue.push(key)
      }
      pump()
      return wait.promise
    },
  }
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
    if (entry.stale && !entry.promise) void request(key)
  }, [key])
  const reload = useCallback(() => (key ? request(key) : Promise.resolve()), [key])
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
    const controller = new AbortController()
    const batch = createBatch(controller.signal, concurrency)
    for (const entry of entries) {
      entry.listeners.add(bump)
      entry.owners.add(batch)
    }
    // Stale keys queue for the batch's slots; later requests for them (invalidations) queue the same way.
    list.forEach((key, index) => {
      if (entries[index]!.stale) void batch.enqueue(key)
    })
    return () => {
      for (const entry of entries) {
        entry.listeners.delete(bump)
        entry.owners.delete(batch)
      }
      controller.abort()
      // Keys this batch had queued but not started are dropped with it. Anyone still reading one (the open
      // Environment tab's variables) would wait forever, so ask again for them: after this commit's effects,
      // so a next batch that keeps the key owns the request and its slot; otherwise it loads directly.
      queueMicrotask(() => {
        for (const [index, entry] of entries.entries()) {
          if (entry.stale && !entry.promise && entry.listeners.size > 0) void request(list[index]!)
        }
      })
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
    if (entry.listeners.size > 0) pending.push(request(key))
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
        if (document.visibilityState === "visible") await request(key)
        tick()
      }, intervalMs)
    }
    const onVisible = () => {
      if (document.visibilityState === "visible") void request(key)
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
