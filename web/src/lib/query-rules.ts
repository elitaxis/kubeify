import type { Query, QueryClient } from "@tanstack/react-query"

// How this app's reads refresh, apart from React and the API client so `pnpm test:unit` can run it in Node.

type Test = (query: Query) => boolean

// Marks matching answers stale and fetches the ones on screen again. Query leaves some cases to us:
//  - A read under way may have started before the change, and its old answer would count as fresh. Query starts it over
//    only when it has an earlier answer and someone shows it; the others are stopped here, to be read when needed.
//  - A read that failed while nobody shows it would stay failed when it's opened again, so it's forgotten.
//  - An answer whose last poll failed goes back to being merely stale, so `isLoading` can tell this refresh from the
//    next poll.
export async function refreshMatching(client: QueryClient, matches: Test): Promise<void> {
  const unanswered: Test = (query) => query.state.data === undefined && matches(query)
  await client.cancelQueries({ predicate: (query) => query.state.fetchStatus !== "idle" && (unanswered(query) || (!query.isActive() && matches(query))) })
  client.removeQueries({ type: "inactive", predicate: (query) => query.state.status === "error" && unanswered(query) })
  for (const query of client.getQueryCache().findAll({ predicate: matches })) {
    if (query.state.status === "error" && query.state.data !== undefined) query.setState({ status: "success", error: null })
  }
  await client.invalidateQueries({ predicate: matches })
}

// Replaces a cached answer and cancels any older in-flight read (such as a background poll) so a delayed response
// cannot overwrite it and the query returns to idle for normal garbage collection.
export function replaceCachedQuery<T>(client: QueryClient, queryKey: readonly unknown[], data: T): void {
  void client.cancelQueries({ queryKey, exact: true }, { silent: true, revert: true })
  client.setQueryData(queryKey, data)
}

// There is nothing to show yet, or someone asked for fresh data. A poll over an answer on screen isn't loading, whether
// the last one worked or not.
export function isLoading({ data, error, isStale }: { data: unknown; error: unknown; isStale: boolean }): boolean {
  return !error && (data === undefined || isStale)
}

const POLL_BACKOFF_MAX_MS = 60_000

// How long until the next poll: `intervalMs`, or while requests fail about twice the time they have been failing for,
// up to a minute.
export function pollDelay({ status, dataUpdatedAt, errorUpdatedAt, errorUpdateCount }: Query["state"], intervalMs: number): number {
  if (status !== "error") return intervalMs
  const wait = dataUpdatedAt ? 2 * Math.max(intervalMs, errorUpdatedAt - dataUpdatedAt) : intervalMs * 2 ** errorUpdateCount
  return Math.max(intervalMs, Math.min(POLL_BACKOFF_MAX_MS, wait))
}
