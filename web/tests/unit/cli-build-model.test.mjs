// Unit tests for the `kubeify build` token helpers (`pnpm test:unit`; Node runs the TypeScript module directly).
import assert from "node:assert/strict"
import { test } from "node:test"
import { CLI_BUILD_PERMISSIONS, cliBuildCommands } from "../../src/features/resources/cli-build-model.ts"

test("the token can build and deploy and read logs, nothing else", () => {
  assert.deepEqual(CLI_BUILD_PERMISSIONS, ["deploy:create", "resource:read", "log:read"])
})

test("commands name the panel and the resource, and never a token value", () => {
  const c = cliBuildCommands("https://kubeify.example.com", "0190c0de-0000-7000-8000-000000000000")
  assert.match(c.local, /^kubeify login https:\/\/kubeify\.example\.com\n/)
  assert.match(c.local, /--resource 0190c0de-0000-7000-8000-000000000000 --deploy/)
  assert.match(c.workflow, /KUBEIFY_TOKEN: \$\{\{ secrets\.KUBEIFY_TOKEN \}\}/)
  assert.match(c.workflow, /KUBEIFY_RESOURCE: 0190c0de-0000-7000-8000-000000000000/)
  assert.doesNotMatch(c.local + c.workflow, /kbt_/)
})
