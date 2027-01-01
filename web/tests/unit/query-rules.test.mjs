import assert from "node:assert/strict"
import test from "node:test"
import { QueryClient, QueryObserver } from "@tanstack/react-query"
import { isLoading, pollDelay, refreshMatching, replaceCachedQuery } from "../../src/lib/query-rules.ts"

// The defaults of src/lib/data.ts that these rules exist for.
const newClient = () => new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false, retryOnMount: false, networkMode: "always" } } })
const all = () => true
const settle = () => new Promise((resolve) => setTimeout(resolve, 5))

// A read whose answers the test gives, in the order they were asked.
function controlled(client, key = ["api", "/projects"]) {
  const asked = []
  const options = { queryKey: key, queryFn: ({ signal }) => new Promise((resolve, reject) => asked.push({ resolve, reject, signal })) }
  return { asked, options, read: () => client.getQueryData(key), show: () => new QueryObserver(client, options).subscribe(() => {}) }
}

test("a change during the first load asks again, and the old answer is dropped", async () => {
  const client = newClient()
  const { asked, read, show } = controlled(client)
  const hide = show()
  const refreshed = refreshMatching(client, all)
  await settle()
  assert.equal(asked.length, 2)
  assert.equal(asked[0].signal.aborted, true)
  asked[0].resolve("before the change")
  asked[1].resolve("after the change")
  await refreshed
  assert.equal(read(), "after the change")
  hide()
})

test("a first load nobody shows starts over when it is shown", async () => {
  const client = newClient()
  const { asked, options, read, show } = controlled(client)
  client.query(options).catch(() => {})
  await refreshMatching(client, all)
  assert.equal(asked.length, 1)
  const hide = show()
  await settle()
  asked[1].resolve("fresh")
  await settle()
  assert.equal(read(), "fresh")
  hide()
})

test("an old answer nobody shows can't pass for a fresh one", async () => {
  const client = newClient()
  const { asked, options, read, show } = controlled(client, ["api", "/me/sessions"])
  show()()
  asked[0].resolve("two sessions")
  await settle()
  await refreshMatching(client, all)
  // A route's loader reads it again; the person turns back before the page is there.
  client.query(options).catch(() => {})
  await settle()
  assert.equal(asked.length, 2)
  await refreshMatching(client, all)
  asked[1].resolve("two sessions")
  await settle()
  const hide = show()
  await settle()
  assert.equal(asked.length, 3)
  asked[2].resolve("one session")
  await settle()
  assert.equal(read(), "one session")
  hide()
})

test("a failed read nobody shows is tried again once something refreshed it, and not before", async () => {
  const client = newClient()
  const { asked, read, show } = controlled(client)
  const hide = show()
  asked[0].reject(new Error("503"))
  await settle()
  hide()
  show()()
  assert.equal(asked.length, 1)
  await refreshMatching(client, all)
  const hideAgain = show()
  assert.equal(asked.length, 2)
  asked[1].resolve("recovered")
  await settle()
  assert.equal(read(), "recovered")
  hideAgain()
})

test("an answer on screen stays while it is refreshed; others are left alone", async () => {
  const client = newClient()
  const mine = controlled(client)
  const other = controlled(client, ["api", "/servers"])
  const hides = [mine.show(), other.show()]
  mine.asked[0].resolve("one")
  other.asked[0].resolve("server")
  await settle()
  const refreshed = refreshMatching(client, (query) => query.queryKey[1] === "/projects")
  await settle()
  assert.equal(mine.read(), "one")
  assert.deepEqual([mine.asked.length, other.asked.length], [2, 1])
  mine.asked[1].resolve("two")
  await refreshed
  assert.equal(mine.read(), "two")
  hides.forEach((hide) => hide())
})

test("a refresh is loading even when the last poll failed, and a poll never is", async () => {
  const client = newClient()
  const { asked, options } = controlled(client)
  const observer = new QueryObserver(client, options)
  const hide = observer.subscribe(() => {})
  const loading = () => isLoading(observer.getCurrentResult())
  assert.equal(loading(), true)
  asked[0].resolve("one")
  await settle()
  assert.equal(loading(), false)

  const poll = () => void observer.refetch({ cancelRefetch: false })
  poll()
  await settle()
  assert.equal(loading(), false)
  asked[1].reject(new Error("503"))
  await settle()
  poll()
  await settle()
  assert.equal(loading(), false)
  asked[2].reject(new Error("503"))
  await settle()

  // The canvas keeps a link to a resource just created while this is true.
  const refreshed = refreshMatching(client, all)
  await settle()
  assert.equal(loading(), true)
  assert.equal(observer.getCurrentResult().data, "one")
  asked[3].resolve("two")
  await refreshed
  assert.deepEqual([loading(), observer.getCurrentResult().data], [false, "two"])
  hide()
})

test("polling backs off while requests fail, up to a minute, with or without an earlier answer", () => {
  const never = (errorUpdateCount) => pollDelay({ status: "error", dataUpdatedAt: 0, errorUpdatedAt: 1, errorUpdateCount }, 5000)
  assert.deepEqual([1, 2, 3, 4, 9].map(never), [10_000, 20_000, 40_000, 60_000, 60_000])
  const failingFor = (ms) => pollDelay({ status: "error", dataUpdatedAt: 1000, errorUpdatedAt: 1000 + ms, errorUpdateCount: 7 }, 5000)
  assert.deepEqual([5000, 15_000, 90_000].map(failingFor), [10_000, 30_000, 60_000])
  assert.equal(pollDelay({ status: "success", dataUpdatedAt: 1, errorUpdatedAt: 0, errorUpdateCount: 3 }, 5000), 5000)
  // Slow polls never get faster by failing.
  assert.equal(pollDelay({ status: "error", dataUpdatedAt: 0, errorUpdatedAt: 1, errorUpdateCount: 1 }, 300_000), 300_000)
})

test("replacing cached data cancels an in-flight read and returns the query to idle", async () => {
  const client = newClient()
  const key = ["api", "/resources/r1/image-updates"]
  const { asked, read, show } = controlled(client, key)
  const hide = show()
  asked[0].resolve({ enabled: false })
  await settle()
  void client.refetchQueries({ queryKey: key, exact: true })
  await settle()
  assert.equal(asked.length, 2)
  replaceCachedQuery(client, key, { enabled: true })
  assert.equal(asked[1].signal.aborted, true)
  asked[1].resolve({ enabled: false })
  await settle()
  assert.deepEqual(read(), { enabled: true })
  assert.equal(client.getQueryState(key)?.fetchStatus, "idle")
  hide()
})
