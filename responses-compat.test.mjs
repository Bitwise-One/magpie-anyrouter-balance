import { test, expect } from "bun:test"
import { prepareResponsesBody } from "./responses-compat.mjs"

const definition = { type: "function", name: "lookup", parameters: { type: "object", properties: {} }, defer_loading: true }
const search = (call_id, extra = {}) => ({ type: "tool_search_call", id: `tsc_${call_id}`, call_id, arguments: { query: "lookup" }, status: "completed", ...extra })
const result = (call_id, tools = [definition]) => ({ type: "tool_search_output", call_id, tools })
const prepare = body => JSON.parse(prepareResponsesBody(JSON.stringify(body)))

test("invalid JSON and non-object bodies pass through byte for byte", () => {
  for (const body of ["not json", "null", "[]", "42", '"hello"']) expect(prepareResponsesBody(body)).toBe(body)
})

test("unchanged objects retain original whitespace and preserve opaque history", () => {
  const body = ' { "input": [{"type":"reasoning","id":"rs_1","encrypted_content":"opaque","summary":[]},{"type":"compaction","encrypted_content":"checkpoint"},{"type":"message","role":"user","content":"hello"}], "other": true }\n'
  expect(prepareResponsesBody(body)).toBe(body)
})

test("namespace descriptions are filled without replacing explicit descriptions", () => {
  const body = prepare({ tools: [
    { type: "namespace", name: "db", description: "  ", tools: [definition] },
    { type: "namespace", name: "docs", description: "Consumer description", tools: [] },
    { type: "namespace", tools: [] },
  ] })
  expect(body.tools[0].description).toContain("db")
  expect(body.tools[0].description.trim().length).toBeGreaterThan(0)
  expect(body.tools[1].description).toBe("Consumer description")
  expect(body.tools[2]).not.toHaveProperty("description")
})

test("deferred markers are removed only from complete function and namespace definitions", () => {
  const skeletal = { type: "function", name: "later", defer_loading: true }
  const incompleteNamespace = { type: "namespace", name: "later", description: "Later", defer_loading: true, tools: [skeletal] }
  const body = prepare({ tools: [definition, skeletal,
    { type: "namespace", name: "db", tools: [definition], defer_loading: true }, incompleteNamespace,
    { type: "tool_search", defer_loading: true },
  ] })
  expect(body.tools[0]).not.toHaveProperty("defer_loading")
  expect(body.tools[1]).toEqual(skeletal)
  expect(body.tools[2]).not.toHaveProperty("defer_loading")
  expect(body.tools[2].tools[0]).not.toHaveProperty("defer_loading")
  expect(body.tools[3]).toEqual(incompleteNamespace)
  expect(body.tools[4]).toEqual({ type: "tool_search", defer_loading: true })
})

test("nested definitions in existing additional_tools are normalized in place", () => {
  const body = prepare({ input: [{ type: "additional_tools", role: "developer", tools: [
    { type: "namespace", name: "outer", defer_loading: true, tools: [
      { type: "namespace", name: "inner", defer_loading: true, tools: [definition] },
    ] },
  ] }] })
  const outer = body.input[0].tools[0]
  expect(outer.description).toContain("outer")
  expect(outer.tools[0].description).toContain("inner")
  expect(outer).not.toHaveProperty("defer_loading")
  expect(outer.tools[0]).not.toHaveProperty("defer_loading")
  expect(outer.tools[0].tools[0]).not.toHaveProperty("defer_loading")
  expect(body.input[0].role).toBe("developer")
})

test("paired searches become function exchanges and load discoveries after their results", () => {
  const body = prepare({ tools: [{ type: "tool_search", execution: "client" }], input: [
    search("one", { consumer: "retained" }), result("one"),
    { type: "message", role: "user", content: "Use lookup" },
  ] })
  expect(body.tools).toEqual([{ type: "tool_search", execution: "client" }])
  expect(body.input[0]).toMatchObject({ type: "function_call", id: "fc_one", call_id: "one", name: "tool_search", arguments: '{"query":"lookup"}', status: "completed", consumer: "retained" })
  expect(body.input[1]).toMatchObject({ type: "function_call_output", call_id: "one" })
  expect(body.input[1].output).toContain("lookup")
  expect(body.input[1]).not.toHaveProperty("tools")
  expect(body.input[2]).toEqual({ type: "additional_tools", role: "developer", tools: [
    { type: "function", name: "lookup", parameters: { type: "object", properties: {} } },
  ] })
  expect(body.input[3]).toEqual({ type: "message", role: "user", content: "Use lookup" })
})

test("empty search results remain paired without inventing discovered tools", () => {
  const body = prepare({ input: [search("none", { id: "consumer_id", arguments: "{}" }), result("none", [])] })
  expect(body.input).toHaveLength(2)
  expect(body.input[0].id).toBe("consumer_id")
  expect(body.input[0].arguments).toBe("{}")
  expect(body.input[1].type).toBe("function_call_output")
  expect(typeof body.input[1].output).toBe("string")
})

test("unpaired and ambiguous search histories are not rewritten", () => {
  const tools = [{ type: "function", name: "lookup", parameters: {} }]
  for (const input of [
    [search("missing")],
    [result("orphan", tools)],
    [result("early", tools), search("early")],
    [search("one"), result("different", tools)],
    [search("dup"), search("dup"), result("dup", tools)],
    [search("one"), result("one", null)],
  ]) {
    const text = JSON.stringify({ input })
    expect(prepareResponsesBody(text)).toBe(text)
  }
})

test("an incomplete parallel group cannot convert or expose a completed search", () => {
  const tools = [{ type: "function", name: "lookup", parameters: {} }]
  const input = [search("search"), { type: "function_call", call_id: "pending", name: "other", arguments: "{}" }, result("search", tools),
    { type: "message", role: "user", content: "interleaved" }]
  const text = JSON.stringify({ input })
  expect(prepareResponsesBody(text)).toBe(text)
})

test("interleaved parallel results load only after every function and custom result", () => {
  const reasoning = { type: "reasoning", encrypted_content: "keep", summary: [{ type: "summary_text", text: "Keep summary" }] }
  const message = { type: "message", role: "assistant", content: [{ type: "output_text", text: "Waiting" }] }
  const customCall = { type: "custom_tool_call", call_id: "custom", name: "code", input: "x" }
  const customOutput = { type: "custom_tool_call_output", call_id: "custom", output: "ok" }
  const ordinaryOutput = { type: "function_call_output", call_id: "ordinary", output: "ok" }
  const body = prepare({ input: [search("a"), customCall,
    { type: "function_call", call_id: "ordinary", name: "other", arguments: "{}" }, search("b"),
    result("b", [{ type: "function", name: "second", parameters: {} }]), reasoning, customOutput, message,
    result("a"), ordinaryOutput, { type: "compaction", encrypted_content: "checkpoint" },
  ] })
  expect(body.input.map(item => item.type)).toEqual([
    "function_call", "custom_tool_call", "function_call", "function_call", "function_call_output", "reasoning",
    "custom_tool_call_output", "message", "function_call_output", "function_call_output", "additional_tools", "compaction",
  ])
  expect(body.input[5]).toEqual(reasoning)
  expect(body.input[6]).toEqual(customOutput)
  expect(body.input[7]).toEqual(message)
  expect(body.input[9]).toEqual(ordinaryOutput)
  expect(body.input[10].tools.map(tool => tool.name)).toEqual(["second", "lookup"])
  expect(body.input[11]).toEqual({ type: "compaction", encrypted_content: "checkpoint" })
})

test("nested discovered namespaces use qualified leaf names and preserve custom definitions", () => {
  const custom = { type: "custom", name: "script", description: "Run script", format: { type: "text" }, defer_loading: true, extra: { keep: true } }
  const tools = [{ type: "namespace", name: "db", tools: [
    { type: "namespace", name: "admin", tools: [definition] }, custom,
  ] }]
  const body = prepare({ tools: [custom], input: [search("nested"), result("nested", tools)] })
  expect(body.tools[0]).toEqual(custom)
  expect(body.input[1].output).toContain("db.admin.lookup")
  expect(body.input[1].output).toContain("db.script")
  expect(body.input[2].tools[0].tools[1]).toEqual(custom)
  expect(body.input[2].tools[0].tools[0].tools[0]).not.toHaveProperty("defer_loading")
})

test("separate complete search groups retain order and repeated transformations are byte-stable", () => {
  const text = JSON.stringify({ input: [search("one"), result("one"),
    { type: "message", role: "user", content: "Again" }, search("two"), result("two")] })
  const once = prepareResponsesBody(text)
  const body = JSON.parse(once)
  expect(body.input.map(item => item.type)).toEqual(["function_call", "function_call_output", "additional_tools", "message", "function_call", "function_call_output", "additional_tools"])
  expect(prepareResponsesBody(once)).toBe(once)
})

test("non-object array entries and unrelated tools are preserved", () => {
  const body = prepare({ tools: [null, 1, { type: "web_search", defer_loading: true }, definition], input: [null, "opaque", 7] })
  expect(body.tools.slice(0, 3)).toEqual([null, 1, { type: "web_search", defer_loading: true }])
  expect(body.input).toEqual([null, "opaque", 7])
})

test("duplicate or mismatched parallel results leave native search history intact", () => {
  const tools = [{ type: "function", name: "lookup", parameters: {} }]
  for (const input of [
    [search("one"), result("one", tools), result("one", tools)],
    [search("one"), { type: "function_call_output", call_id: "one", output: "wrong kind" }],
    [search("one"), { type: "custom_tool_call", call_id: "custom", name: "code", input: "x" },
      result("one", tools), { type: "function_call_output", call_id: "custom", output: "wrong kind" }],
  ]) {
    const text = JSON.stringify({ input })
    expect(prepareResponsesBody(text)).toBe(text)
  }
})

test("discovered skeletal tools retain deferred flags without inventing schemas", () => {
  const skeletal = { type: "function", name: "later", defer_loading: true }
  const body = prepare({ input: [search("skeleton"), result("skeleton", [skeletal])] })
  expect(body.input[1].type).toBe("function_call_output")
  expect(body.input[1].output).toContain("later")
  expect(body.input[2].tools).toEqual([skeletal])
})

test("converted function exchanges omit native search execution fields", () => {
  const body = prepare({ input: [search("execution", { execution: "client" }),
    { ...result("execution"), execution: "client" }] })
  expect(body.input[0].type).toBe("function_call")
  expect(body.input[1].type).toBe("function_call_output")
  expect(body.input[0]).not.toHaveProperty("execution")
  expect(body.input[1]).not.toHaveProperty("execution")
})

test("parallel namespace discoveries merge without duplicate names or lost tools", () => {
  const namespace = name => ({ type: "namespace", name: "db", tools: [
    { type: "function", name, parameters: { type: "object", properties: {} } },
  ] })
  const body = prepare({ input: [search("first"), search("second"),
    result("first", [namespace("read")]), result("second", [namespace("write")])] })
  const loaded = body.input.at(-1).tools
  expect(loaded.map(tool => tool.name)).toEqual(["db"])
  expect(loaded[0].tools.map(tool => tool.name)).toEqual(["read", "write"])
})

test("synthesized function item IDs cannot collide with retained history IDs", () => {
  const body = prepare({ input: [search("collision", { id: "tsc_x" }),
    { type: "function_call", id: "fc_x", call_id: "ordinary", name: "other", arguments: "{}" },
    result("collision"), { type: "function_call_output", call_id: "ordinary", output: "ok" }] })
  expect(body.input[0].id).not.toBe("fc_x")
  expect(body.input[1].id).toBe("fc_x")
  const text = JSON.stringify(body)
  expect(prepareResponsesBody(text)).toBe(text)
})
