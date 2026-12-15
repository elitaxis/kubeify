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
  // The load in flight is a background refresh (polling): it doesn't publish `loading` over data on screen.
  quiet?: boolean
  listeners: Set<() => void>
  snapshot: Snapshot<unknown>
  // When the last reader left (ms since epoch), for eviction; undefined while someone reads it.
  idleSince?: number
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

// Entries nobody reads are dropped this long after the last reader left, and beyond this many the oldest go
// first: keys that change per visit (a time range, a pod's log) would otherwise pile up for the whole session.
const EVICT_AFTER_MS = 5 * 60_000
const MAX_IDLE_ENTRIES = 200
let sweepTimer: number | undefined

const unread = (entry: Entry) => entry.listeners.size === 0 && entry.owners.size === 0 && !entry.promise

function sweep() {
  sweepTimer = undefined
  const cutoff = Date.now() - EVICT_AFTER_MS
  const idleEntries: [string, Entry][] = []
  for (const [key, entry] of cache) {
    if (!unread(entry)) continue
    if ((entry.idleSince ?? 0) <= cutoff) cache.delete(key)
    else idleEntries.push([key, entry])
  }
  if (idleEntries.length > MAX_IDLE_ENTRIES) {
    idleEntries.sort((a, b) => (a[1].idleSince ?? 0) - (b[1].idleSince ?? 0))
    for (const [key] of idleEntries.slice(0, idleEntries.length - MAX_IDLE_ENTRIES)) cache.delete(key)
  }
  if (idleEntries.length > 0) scheduleSweep()
}

function scheduleSweep() {
  if (sweepTimer === undefined && typeof window !== "undefined") sweepTimer = window.setTimeout(sweep, EVICT_AFTER_MS / 5)
}

// A reader left: once nobody reads the entry, start its eviction clock.
function released(entry: Entry) {
  if (entry.listeners.size === 0 && entry.owners.size === 0) {
    entry.idleSince = Date.now()
    scheduleSweep()
  }
}

// Structural equality for JSON values, to keep the cached object when a refetch returns the same answer.
function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length) return false
    for (let index = 0; index < a.length; index += 1) if (!sameJson(a[index], b[index])) return false
    return true
  }
  if (Array.isArray(b)) return false
  const left = a as Record<string, unknown>
  const right = b as Record<string, unknown>
  const keys = Object.keys(left)
  if (keys.length !== Object.keys(right).length) return false
  for (const key of keys) if (!Object.hasOwn(right, key) || !sameJson(left[key], right[key])) return false
  return true
}

function entryFor(key: string): Entry {
  let entry = cache.get(key)
  if (!entry) {
    // Idle until someone subscribes (a key only invalidated or set has no reader yet).
    entry = { owners: new Set(), loading: false, stale: true, listeners: new Set(), snapshot: { data: undefined, error: undefined, loading: true }, idleSince: Date.now() }
    cache.set(key, entry)
    scheduleSweep()
  }
  return entry
}

function publish(entry: Entry) {
  // `loading` shows only while there's nothing to show yet or someone asked for fresh data (a reload, an
  // invalidate); a background poll over data on screen stays quiet.
  const loading = entry.loading && !(entry.quiet && entry.data !== undefined)
  const previous = entry.snapshot
  if (previous.data === entry.data && previous.error === entry.error && previous.loading === loading) {
    // Nothing a reader renders from changed (a poll got the same answer): keep the snapshot, so nothing
    // re-renders. Its "updated … ago" time is refreshed in place; screens showing it re-render on their clock.
    previous.updatedAt = entry.updatedAt
    return
  }
  entry.snapshot = { data: entry.data, error: entry.error, loading, updatedAt: entry.updatedAt }
  for (const listener of entry.listeners) listener()
}

function load(key: string, signal?: AbortSignal, quiet = false): Promise<void> {
  const entry = entryFor(key)
  if (entry.promise) {
    // A reload asked for while a background poll runs: that poll is the fetch, but say it's loading.
    if (!quiet && entry.quiet) {
      entry.quiet = false
      publish(entry)
    }
    return entry.promise
  }
  entry.loading = true
  entry.quiet = quiet
  entry.stale = false
  publish(entry)
  entry.promise = apiFetch<unknown>(key, signal ? { signal } : undefined)
    .then(
      (data) => {
        // The same answer as before keeps the same object, so memos over it don't rebuild.
        if (!sameJson(entry.data, data)) entry.data = data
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
      entry.quiet = false
      entry.promise = undefined
      publish(entry)
      if (unread(entry)) released(entry)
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
function request(key: string, quiet = false): Promise<void> {
  const entry = entryFor(key)
  if (!entry.promise) entry.stale = true
  const owner = liveOwner(entry)
  return owner ? owner.enqueue(key) : load(key, undefined, quiet)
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
      entry.idleSince = undefined
      return () => {
        entry.listeners.delete(listener)
        released(entry)
      }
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
      entry.idleSince = undefined
    }
    // Stale keys queue for the batch's slots; later requests for them (invalidations) queue the same way.
    list.forEach((key, index) => {
      if (entries[index]!.stale) void batch.enqueue(key)
    })
    return () => {
      for (const entry of entries) {
        entry.listeners.delete(bump)
        entry.owners.delete(batch)
        released(entry)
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

// The value cached now for `key`, if any (for writes that must merge into the latest state).
export function getCached<T>(key: string): T | undefined {
  return cache.get(key)?.data as T | undefined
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

// Polling, one timer per key however many screens poll it: the shortest interval asked for wins, a tick is
// skipped when the key was fetched recently anyway (a reload, another reader), and failures back off.
const POLL_BACKOFF_MAX_MS = 60_000

interface Poller {
  intervals: Map<symbol, number>
  timer?: number
  failures: number
  // When the last poll was started (ms since epoch).
  lastPoll: number
  onVisible: () => void
}

const pollers = new Map<string, Poller>()

function pollDelay(poller: Poller): number {
  const base = Math.min(...poller.intervals.values())
  return poller.failures ? Math.max(base, Math.min(POLL_BACKOFF_MAX_MS, base * 2 ** poller.failures)) : base
}

function lastFetched(key: string, poller: Poller): number {
  return Math.max(poller.lastPoll, cache.get(key)?.updatedAt ?? 0)
}

async function poll(key: string, poller: Poller) {
  poller.timer = undefined
  if (pollers.get(key) !== poller) return
  const base = Math.min(...poller.intervals.values())
  const recent = Date.now() - lastFetched(key, poller) < base * 0.9
  if (document.visibilityState === "visible" && !(recent && !cache.get(key)?.error)) {
    poller.lastPoll = Date.now()
    await request(key, true)
    poller.failures = cache.get(key)?.error ? poller.failures + 1 : 0
  }
  schedulePoll(key, poller)
}

function schedulePoll(key: string, poller: Poller) {
  if (pollers.get(key) !== poller) return
  window.clearTimeout(poller.timer)
  const wait = Math.max(0, pollDelay(poller) - (Date.now() - lastFetched(key, poller)))
  poller.timer = window.setTimeout(() => void poll(key, poller), wait)
}

// Refetches `key` every `intervalMs` while the page is visible, and right away when it becomes visible again.
// For state the API doesn't push (server heartbeats); the cached data stays on screen between requests.
export function usePolling(key: string | null, intervalMs: number): void {
  useEffect(() => {
    if (!key) return
    let poller = pollers.get(key)
    if (!poller) {
      const created: Poller = {
        intervals: new Map(),
        failures: 0,
        lastPoll: Date.now(),
        onVisible: () => {
          if (document.visibilityState !== "visible") return
          created.lastPoll = Date.now()
          void request(key, true)
        },
      }
      poller = created
      pollers.set(key, created)
      document.addEventListener("visibilitychange", created.onVisible)
    }
    const id = Symbol(key)
    const current = poller
    current.intervals.set(id, intervalMs)
    schedulePoll(key, current)
    return () => {
      current.intervals.delete(id)
      if (current.intervals.size > 0) {
        schedulePoll(key, current)
        return
      }
      window.clearTimeout(current.timer)
      document.removeEventListener("visibilitychange", current.onVisible)
      pollers.delete(key)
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
