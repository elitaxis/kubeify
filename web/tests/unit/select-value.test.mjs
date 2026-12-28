import assert from "node:assert/strict"
import test from "node:test"
import { selectValue } from "../../src/components/ui/select-value.ts"

test("an empty value is the placeholder, unless it is an option", () => {
  const servers = [{ value: "s1" }]
  assert.equal(selectValue("", servers), null)
  assert.equal(selectValue("", [{ value: "" }, ...servers]), "")
  assert.equal(selectValue("s1", servers), "s1")
})
