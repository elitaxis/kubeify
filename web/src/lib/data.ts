"use client"

import { useCallback, useEffect, useSyncExternalStore } from "react"
import { apiFetch } from "./api/client"

// A small read cache keyed by API path: screens share responses, and mutations
// refresh what they touched with `invalidate("/orgs/…")`.

interface Entry {
  data?: unknown
  error?: unknown
  loading: boolean
  stale: boolean
  promise?: Promise<void>
  listeners: Set<() => void>
  snapshot: Snapshot<unknown>
}

export interface Snapshot<T> {
  data: T | undefined
  error: unknown
  loading: boolean
}

const cache = new Map<string, Entry>()
const idle: Snapshot<never> = { data: undefined, error: undefined, loading: false }

function entryFor(key: string): Entry {
  let entry = cache.get(key)
  if (!entry) {
    entry = { loading: false, stale: true, listeners: new Set(), snapshot: { data: undefined, error: undefined, loading: true } }
    cache.set(key, entry)
  }
  return entry
}

function publish(entry: Entry) {
  entry.snapshot = { data: entry.data, error: entry.error, loading: entry.loading }
  for (const listener of entry.listeners) listener()
}

function load(key: string): Promise<void> {
  const entry = entryFor(key)
  if (entry.promise) return entry.promise
  entry.loading = true
  entry.stale = false
  publish(entry)
  entry.promise = apiFetch<unknown>(key)
    .then(
      (data) => {
        entry.data = data
        entry.error = undefined
      },
      (error: unknown) => {
        if (error instanceof DOMException && error.name === "AbortError") return
        entry.error = error
      },
    )
    .finally(() => {
      entry.loading = false
      entry.promise = undefined
      publish(entry)
      if (entry.stale && entry.listeners.size > 0) void load(key)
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
  publish(entry)
}

export function clearCache(): void {
  cache.clear()
}
