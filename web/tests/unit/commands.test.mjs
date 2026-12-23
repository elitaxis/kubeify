// Unit tests for typed commands and for the errors of list items (`pnpm test:unit`).
import assert from "node:assert/strict"
import { test } from "node:test"
import { joinCommand, splitCommand } from "../../src/features/resources/model.ts"

test("a typed command is read like a shell reads it", () => {
  assert.deepEqual(splitCommand("  echo  ready "), ["echo", "ready"])
  assert.deepEqual(splitCommand(`sh -c "./migrate up"`), ["sh", "-c", "./migrate up"])
  assert.deepEqual(splitCommand(`run --name="a b" 'it is'`), ["run", "--name=a b", "it is"])
  assert.deepEqual(splitCommand(`sh -c "echo \\"hi\\""`), ["sh", "-c", `echo "hi"`])
  assert.deepEqual(splitCommand(`grep \\d+ a\\ b ""`), ["grep", "\\d+", "a b", ""])
  assert.deepEqual(splitCommand(`echo "open`), ["echo", "open"])
  assert.deepEqual(splitCommand("   "), [])
})

test("a stored command shows as text that reads back the same", () => {
  for (const command of [["echo", "ready"], ["sh", "-c", `echo "hi" 'there' && a\\b`], ["", " "], ["C:\\dir\\x", "tab\there"], ["\\", `\\"`]]) assert.deepEqual(splitCommand(joinCommand(command)), command)
})
