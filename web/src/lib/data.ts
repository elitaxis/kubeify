import { noop, QueryCache, QueryClient, queryOptions, useQueries, useQuery, useQueryClient, type Query } from "@tanstack/react-query"
import { useCallback, useLayoutEffect, useMemo } from "react"
import { apiFetch } from "./api/client"
import { isLoading, pollDelay, refreshMatching } from "./query-rules"

// Reads from the API through TanStack Query, keyed by API path: screens share responses, and changes refresh what
// they touched with `invalidate("/orgs/…")`.

// What went wrong with each key last. Query forgets it as soon as the next try starts; the page keeps saying it until the
// answer is there, instead of blinking. It goes when Query drops the key.
const failures = new Map<string | null, unknown>()

// An answer stays good until something invalidates or polls it, and is dropped five minutes after its last reader
// left. A failed read stays failed until someone asks again. Requests run even when the browser thinks it's
// offline: the server is often on the same network.
function createQueryClient(): QueryClient {
  const queryCache = new QueryCache({
    onError: (error, query) => void failures.set(pathOf(query), error),
    onSuccess: (_, query) => void failures.delete(pathOf(query)),
  })
  queryCache.subscribe((event) => {
    if (event.type === "removed") failures.delete(pathOf(event.query))
  })
  return new QueryClient({
    queryCache,
    defaultOptions: {
      queries: {
        staleTime: Infinity,
        gcTime: 5 * 60_000,
        retry: false,
        retryOnMount: false,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        networkMode: "always",
      },
    },
  })
}

let browserClient: QueryClient | undefined

// One client per browser tab; prerendering gets a fresh one for every page, so pages never share answers.
export function getQueryClient(): QueryClient {
  if (typeof window === "undefined") return createQueryClient()
  return (browserClient ??= createQueryClient())
}

const API = "api"

export function apiQuery<T>(key: string) {
  return queryOptions({ queryKey: [API, key] as const, queryFn: ({ signal }) => read<T>(key, signal) })
}

const pathOf = (query: Pick<Query, "queryKey">): string | null => {
  const [scope, key] = query.queryKey
  return scope === API && typeof key === "string" ? key : null
}

// For route loaders: starts a page's requests while its code loads. It doesn't wait for them, because every screen
// draws its own loading and error states, and does nothing when a link is only pointed at.
export function load({ context, preload }: { context: { queryClient: QueryClient }; preload: boolean }, ...keys: string[]): void {
  if (preload) return
  for (const key of keys) void context.queryClient.query(apiQuery(key)).catch(noop)
}

export interface Snapshot<T> {
  data: T | undefined
  error: unknown
  // There is nothing to show yet, or someone asked for fresh data (a reload, an invalidate). A background poll over
  // data on screen stays quiet.
  loading: boolean
  // When the last request succeeded (ms since epoch), for "updated 10 s ago". Reading it doesn't re-render on a
  // poll that got the same answer; screens showing it re-render on their clock.
  readonly updatedAt?: number
}

const idle: Snapshot<never> = { data: undefined, error: undefined, loading: false }

const READ = { notifyOnChangeProps: ["data", "error", "isStale", "status"] as const }

interface ReadResult<T> {
  data: T | undefined
  error: unknown
  isStale: boolean
  dataUpdatedAt: number
}

function snapshotOf<T>(key: string, result: ReadResult<T>): Snapshot<T> {
  const loading = isLoading(result)
  return {
    data: result.data,
    error: result.error ?? (loading ? failures.get(key) : undefined),
    loading,
    updatedAt: result.dataUpdatedAt || undefined,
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
  const client = useQueryClient()
  const result = useQuery({ ...apiQuery<T>(key ?? ""), ...READ, notifyOnChangeProps: [...READ.notifyOnChangeProps], enabled: key !== null })
  const reload = useCallback(() => (key ? refreshMatching(client, (query) => pathOf(query) === key) : Promise.resolve()), [client, key])
  return { ...(key ? snapshotOf(key, result) : idle), reload }
}

// Browsers open only a few connections to one server, so a page reading many keys takes at most this many of them. That
// holds for those keys whoever asks for them: a panel reading one of them, or a refresh.
const SLOTS = 4
let taken = 0
const waiting: (() => void)[] = []
// The keys that `useApiMany` reads now, with how many readers each has.
const crowd = new Map<string, number>()

function join(keys: readonly string[]): () => void {
  for (const key of keys) crowd.set(key, (crowd.get(key) ?? 0) + 1)
  return () => {
    for (const key of keys) {
      const left = (crowd.get(key) ?? 1) - 1
      if (left) crowd.set(key, left)
      else crowd.delete(key)
    }
  }
}

function read<T>(key: string, signal: AbortSignal): Promise<T> {
  const ask = () => apiFetch<T>(key, { signal })
  return crowd.has(key) ? inSlot(signal, ask) : ask()
}

async function inSlot<T>(signal: AbortSignal, run: () => Promise<T>): Promise<T> {
  if (taken >= SLOTS) {
    await new Promise<void>((resolve, reject) => {
      const start = () => {
        signal.removeEventListener("abort", stop)
        resolve()
      }
      const stop = () => {
        waiting.splice(waiting.indexOf(start), 1)
        reject(signal.reason as Error)
      }
      waiting.push(start)
      signal.addEventListener("abort", stop, { once: true })
    })
  } else taken += 1
  try {
    return await run()
  } finally {
    const next = waiting.shift()
    // The slot passes straight to the next one waiting.
    if (next) next()
    else taken -= 1
  }
}

// Many keys at once (one request per resource, say), through the same cache: a few requests at a time, and leaving
// (or changing the keys) cancels what nobody else reads. Pass no keys to fetch nothing.
export function useApiMany<T>(keys: readonly string[]): ReadonlyMap<string, Snapshot<T>> {
  const joined = [...new Set(keys)].join("\n")
  const list = useMemo(() => (joined ? joined.split("\n") : []), [joined])
  // A layout effect, so it's done before Query starts reading (when the component subscribes).
  useLayoutEffect(() => join(list), [list])
  return useQueries({
    queries: list.map((key) => ({
      ...apiQuery<T>(key),
      notifyOnChangeProps: [...READ.notifyOnChangeProps],
    })),
    combine: useCallback((results: ReadResult<T>[]) => new Map(results.map((result, index) => [list[index]!, snapshotOf(list[index]!, result)])), [list]),
  })
}

// Marks matching answers stale and fetches the ones on screen again. A string matches its path and everything under it.
export function invalidate(...matches: (string | ((key: string) => boolean))[]): Promise<void> {
  return refreshMatching(getQueryClient(), (query) => {
    const key = pathOf(query)
    if (key === null) return false
    return matches.some((match) => (typeof match === "string" ? key === match || key.startsWith(`${match}/`) || key.startsWith(`${match}?`) : match(key)))
  })
}

// Whether a read has failed in a way `test` recognizes, for whoever starts listening after it was made.
export function hasFailedRead(client: QueryClient, test: (error: unknown) => boolean): boolean {
  return client.getQueryCache().findAll({ queryKey: [API] }).some((query) => query.state.status === "error" && test(query.state.error))
}

// The answer cached now for `key`, if any (for writes that must merge into the latest state).
export function getCached<T>(key: string): T | undefined {
  return getQueryClient().getQueryData<T>(apiQuery<T>(key).queryKey)
}

// Replaces a cached answer without a request, for responses that already carry the new state.
export function setCached<T>(key: string, data: T): void {
  const client = getQueryClient()
  // Cancel any older in-flight read (such as a background poll) so a delayed response cannot overwrite this value.
  void client.cancelQueries({ queryKey: [API, key], exact: true }, { silent: true, revert: false })
  failures.delete(key)
  client.setQueryData([API, key], data)
}

// Forget a deleted object so revisiting its page can't render the old answer.
export function removeCached(key: string): void {
  getQueryClient().removeQueries({ queryKey: [API, key], exact: true })
}

// Drops everything read so far: it belongs to whoever just signed out.
export function clearCache(): void {
  getQueryClient().removeQueries({ queryKey: [API] })
}

// Refetches `key` every `intervalMs` while the page is visible, and right away when it becomes visible again. For
// state the API doesn't push (server heartbeats); the cached data stays on screen between requests. Every answer
// restarts the wait, so however many screens poll a key, the shortest interval sets the pace.
export function usePolling(key: string | null, intervalMs: number): void {
  useQuery({
    ...apiQuery(key ?? ""),
    enabled: key !== null,
    refetchInterval: (query) => pollDelay(query.state, intervalMs),
    refetchOnWindowFocus: "always",
    // The screens reading the key draw it; this only keeps it fresh.
    notifyOnChangeProps: [],
  })
}
