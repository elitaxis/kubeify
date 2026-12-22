// Unit tests for the readable names of recorded actions and for quota units (`pnpm test:unit`).
import assert from "node:assert/strict"
import { test } from "node:test"
import { isShortSecretWarning } from "../../src/features/resources/model.ts"
import { actionPhrase, auditActionChoices, auditSentence, targetName, wordsFrom } from "../../src/features/activity/actions.ts"
import { scrubTo } from "@ui-sdk/core/number"
import { formatQuota, fromField, inGigabytes, quotaDimensions, toField } from "../../src/features/deploy-controls/quota-units.ts"

test("an action reads as a sentence about its target", () => {
  assert.equal(auditSentence("environment.protection.update", "qa", "environment"), "Changed the protection of qa")
  assert.equal(auditSentence("project.create", "shop", "project"), "Created the project shop")
  assert.equal(auditSentence("resource.purge", "api", "resource"), "Removed api for good")
})

test("an action about nothing in particular stands alone", () => {
  assert.equal(auditSentence("auth.sign_in", "tomasz@example.com", "session"), "Signed in")
  assert.equal(auditSentence("ai.settings", "", "instance_settings"), "Changed the AI chat settings")
})

test("an action this build doesn't know gets words from its identifier, never the identifier", () => {
  const phrase = actionPhrase("widget.frobnicate_all")
  assert.equal(phrase.known, false)
  assert.equal(auditSentence("widget.frobnicate_all", "w1", "widget"), "Widget frobnicate all: w1")
  assert.equal(wordsFrom("cluster.node.drain"), "Cluster node drain")
  assert.equal(targetName("mail_settings"), "Email settings")
  assert.equal(targetName("brand_new_thing"), "Brand new thing")
})

test("the action pick list keeps exact actions and whole groups apart", () => {
  const choices = auditActionChoices()
  const groups = choices.filter((choice) => choice.value.endsWith("*"))
  assert.ok(groups.some((choice) => choice.value === "environment.*" && choice.label === "Environments: everything"))
  const exact = choices.find((choice) => choice.value === "environment.protection.update")
  assert.equal(exact?.label, "Changed the protection of …")
  assert.equal(new Set(choices.map((choice) => choice.value)).size, choices.length)
  for (const choice of choices) assert.ok(!/[._]/.test(choice.label), `${choice.value} reads as words: ${choice.label}`)
})

test("quota limits convert at the edge and round-trip the API's exact values", () => {
  const [, , cpu, memory] = quotaDimensions
  assert.equal(toField(cpu.kind, 1500), 1.5)
  assert.equal(fromField(cpu.kind, 1.5), 1500)
  assert.equal(fromField(cpu.kind, 0.333), 333)
  for (const millicores of [1, 250, 333, 1000, 12_345]) assert.equal(fromField(cpu.kind, toField(cpu.kind, millicores)), millicores)
  assert.equal(toField(memory.kind, 1536), 1536)
  assert.equal(fromField(memory.kind, toField(memory.kind, 1536)), 1536)
  assert.equal(toField(cpu.kind, null), null)
  assert.equal(fromField(cpu.kind, null), null)
  assert.equal(fromField(cpu.kind, Number.NaN), null)
})

test("amounts read in cores, MB and GB", () => {
  const [resources, copies, cpu, memory] = quotaDimensions
  assert.equal(formatQuota(cpu.kind, 0, cpu.noun), "0 cores")
  assert.equal(formatQuota(cpu.kind, 1000, cpu.noun), "1 core")
  assert.equal(formatQuota(cpu.kind, 2500, cpu.noun), "2.5 cores")
  assert.equal(formatQuota(memory.kind, 512, memory.noun), "512 MB")
  assert.equal(formatQuota(memory.kind, 1536, memory.noun), "1.5 GB")
  assert.equal(formatQuota(resources.kind, 1, resources.noun), "1 resource")
  assert.equal(formatQuota(copies.kind, 3, copies.noun), "3 copies")
})

test("small limits read exactly: up to three decimals for cores, GB only where it is exact", () => {
  const [, , cpu, memory] = quotaDimensions
  assert.equal(formatQuota(cpu.kind, 250, cpu.noun), "0.25 cores")
  assert.equal(formatQuota(cpu.kind, 333, cpu.noun), "0.333 cores")
  assert.equal(formatQuota(cpu.kind, 1500, cpu.noun), "1.5 cores")
  assert.equal(formatQuota(cpu.kind, 1, cpu.noun), "0.001 cores")
  assert.equal(formatQuota(memory.kind, 1536, memory.noun), "1.5 GB")
  assert.equal(formatQuota(memory.kind, 1280, memory.noun), "1.25 GB")
  assert.equal(formatQuota(memory.kind, 1100, memory.noun), "1100 MB")
  assert.ok(inGigabytes(2048) && !inGigabytes(1100) && !inGigabytes(512))
  // The reading and the field agree: GB × 1024 is the MB in the field.
  assert.equal(Number(formatQuota(memory.kind, 1536, memory.noun).split(" ")[0]) * 1024, toField(memory.kind, 1536))
})

test("the limit fields step in the API's own unit, so no whole millicore or MB is snapped on blur", () => {
  const cores = { min: 0, max: Number.POSITIVE_INFINITY, step: 0.001 }
  const snapToStep = (value, range) => scrubTo(value, range).value
  for (const millicores of [1, 250, 333, 1500, 12_345]) assert.equal(snapToStep(millicores / 1000, cores), millicores / 1000)
  for (const mb of [1, 100, 1100, 1536]) assert.equal(snapToStep(mb, { min: 0, max: Number.POSITIVE_INFINITY, step: 1 }), mb)
  // What a step of 0.5 did to 250 millicores:
  assert.equal(snapToStep(0.25, { ...cores, step: 0.5 }), 0.5)
})

test("a button step lands on the fine step grid without floating-point noise", () => {
  const range = { min: 0.1, max: Number.POSITIVE_INFINITY, step: 0.001 }
  assert.equal(scrubTo(0.1 + 0.2, range).value, 0.3)
  assert.equal(scrubTo(0.25 + 0.5, range).value, 0.75)
  assert.equal(scrubTo(1.2 + 0.5, range).value, 1.7)
  // Below the minimum is raised to it.
  assert.equal(scrubTo(0.05, range).value, 0.1)
})

test("short secrets warn about visible logs without blocking a deploy", () => {
  const warnings = [
    "PIN: secret values shorter than 4 bytes are too short to be masked in logs",
    "Kubeify can’t hide APP_PIN in logs. Use a secret with at least 4 bytes.",
  ]
  assert.equal(warnings.every(isShortSecretWarning), true)
  assert.equal([...warnings, "URL refers to HOST, which doesn’t exist. Check the variable name."].every(isShortSecretWarning), false)
})
