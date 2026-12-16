import { test, expect } from "bun:test"
import { CookieJar } from "tough-cookie"
import { importAPIKey, importAPIKeys, updateCredential } from "./session.mjs"
import { createModelFetch, modelCatalog, queryKeyUsage, queryModels } from "./relay.mjs"

const API_KEY = "sk-relay-fixture-key"
const PAT = `nap_${"a".repeat(43)}`
const usage = {
  object: "token_usage", name: "fixture", total_granted: 120, total_used: 20,
  total_available: 100, unlimited_quota: false, expires_at: 0,
}

function auth(base, key = API_KEY) {
  return { type: "api", key: importAPIKey(key, PAT), metadata: { origin: base } }
}

async function withServer(handler, run) {
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: handler })
  try { await run(`http://127.0.0.1:${server.port}`) }
  finally { await server.stop(true) }
}

async function safeFailure(operation, kind) {
  try {
    await operation()
    throw new Error("expected request rejection")
  } catch (error) {
    expect(error.name).toBe("AnyRouterError")
    expect(error.kind).toBe(kind)
    expect(error.message).not.toContain(API_KEY)
    expect(error.message).not.toContain(PAT)
  }
}

test("discovery preserves real endpoint metadata and API-key authentication", async () => {
  const rows = [
    { id: "chat", supported_endpoint_types: ["openai"] },
    { id: "responses", supported_endpoint_types: ["openai-response"] },
    { id: "messages", supported_endpoint_types: ["anthropic"] },
    { id: "gemini", supported_endpoint_types: ["gemini"] },
  ]
  await withServer(request => {
    expect(new URL(request.url).pathname).toBe("/tenant/v1/models")
    expect(request.method).toBe("GET")
    expect(request.headers.get("authorization")).toBe(`Bearer ${API_KEY}`)
    return Response.json({ object: "list", data: rows })
  }, async origin => {
    const result = await queryModels({ baseURL: `${origin}/tenant`, credential: auth(origin).key })
    expect(result.models).toEqual(rows)
    expect(JSON.parse(result.credential).apiKey).toBe(API_KEY)
  })
})

test("discovery rejects malformed rows without inventing a fallback model", async () => {
  for (const payload of [{}, { data: {} }, { data: [null] }, { data: [{ id: "" }] },
    { data: [{ id: "bad\nmodel" }] }]) {
    await withServer(() => Response.json(payload), async base => {
      await safeFailure(() => queryModels({ baseURL: base, credential: auth(base).key }), "upstream")
    })
  }
  await withServer(() => Response.json({ data: [] }), async base => {
    expect((await queryModels({ baseURL: base, credential: auth(base).key })).models).toEqual([])
  })
})

test("catalog prefers native declared endpoints and omits unsupported-only models", () => {
  const catalog = modelCatalog([
    { id: "all", supported_endpoint_types: ["openai", "gemini", "openai-response", "anthropic"] },
    { id: "responses", supported_endpoint_types: ["openai", "openai-response", "gemini"] },
    { id: "gemini", supported_endpoint_types: ["openai", "gemini"] },
    { id: "chat", supported_endpoint_types: ["openai"] },
    { id: "legacy" }, { id: "empty", supported_endpoint_types: [] },
    { id: "images-only", supported_endpoint_types: ["image-generation"] },
    { id: "__proto__", supported_endpoint_types: ["openai"] },
  ], "https://anyrouter.top/tenant/")
  expect(Object.getPrototypeOf(catalog)).toBeNull()
  expect(catalog.all.api).toEqual({ id: "all", url: "https://anyrouter.top/tenant/v1", npm: "@ai-sdk/anthropic" })
  expect(catalog.responses.api.npm).toBe("@ai-sdk/openai")
  expect(catalog.gemini.api).toEqual({ id: "gemini", url: "https://anyrouter.top/tenant/v1beta", npm: "@ai-sdk/google" })
  for (const id of ["chat", "legacy", "empty", "__proto__"]) {
    expect(catalog[id].api.npm).toBe("@ai-sdk/openai-compatible")
  }
  expect(Object.hasOwn(catalog, "images-only")).toBe(false)
  expect(Object.keys(modelCatalog([{ id: "unsupported", supported_endpoint_types: ["unknown"] }], "https://anyrouter.top"))).toEqual([])
})

test("catalog does not infer limits or capabilities from familiar model names", () => {
  const catalog = modelCatalog([{ id: "claude-unknown-1m" }, { id: "gpt-999" }], "https://anyrouter.top")
  for (const model of Object.values(catalog)) {
    expect(model.limit).toEqual({ context: 0, output: 0 })
    expect(model.api.npm).toBe("@ai-sdk/openai-compatible")
    expect(model.capabilities.reasoning).toBeUndefined()
    expect(model.capabilities.toolcall).toBe(true)
    expect(model.cost).toBeUndefined()
  }
})

test("exact configured templates provide metadata without changing discovered routing or ids", () => {
  const rows = [{ id: "actual", supported_endpoint_types: ["anthropic"], limit: { context: 32000 } },
    { id: "unknown", limit: { context: Infinity, output: -1 } }]
  const templates = { alias: { id: "actual", name: "Configured name", limit: { context: 64000, output: 4096 },
    tool_call: true, reasoning: false, modalities: { input: ["text", "image"] },
    api: { id: "actual", url: "https://elsewhere.invalid", npm: "@ai-sdk/google" } } }
  const catalog = modelCatalog(rows, "https://anyrouter.top", templates)
  expect(catalog.actual.id).toBe("actual")
  expect(catalog.actual.name).toBe("Configured name")
  expect(catalog.actual.limit).toEqual({ context: 64000, output: 4096 })
  expect(catalog.actual.capabilities.toolcall).toBe(true)
  expect(catalog.actual.capabilities.reasoning).toBe(false)
  expect(catalog.actual.capabilities.input.image).toBe(true)
  expect(catalog.actual.api).toEqual({ id: "actual", url: "https://anyrouter.top/v1", npm: "@ai-sdk/anthropic" })
  expect(catalog.unknown.limit).toEqual({ context: 0, output: 0 })
  expect(rows[0].limit.context).toBe(32000)
})

test("key usage uses the actual code/data object and keeps token quota separate from optional owner quota", async () => {
  for (const data of [usage, { ...usage, user_quota: { total_available: 9000, total_used: 1000 } },
    { ...usage, unlimited_quota: true, total_available: -5, total_granted: 15 }]) {
    await withServer(request => {
      expect(new URL(request.url).pathname).toBe("/api/usage/token/")
      expect(request.headers.get("authorization")).toBe(`Bearer ${API_KEY}`)
      return Response.json({ code: true, message: "ok", data })
    }, async base => {
      const result = await queryKeyUsage({ baseURL: base, credential: auth(base).key })
      expect(result.usage).toEqual(data)
      expect(result.usage.total_available).toBe(data.total_available)
      expect(Object.hasOwn(result.usage, "user_quota")).toBe(Object.hasOwn(data, "user_quota"))
      expect(JSON.parse(result.credential).apiKey).toBe(API_KEY)
    })
  }
})

test("key usage rejects missing, unsafe and wrongly typed quota without manufacturing zero", async () => {
  const bad = [
    { success: true, data: usage }, { code: false, data: usage }, { code: true, data: [] },
    ...["total_granted", "total_used", "total_available", "expires_at"].flatMap(field =>
      [undefined, "100", 1.25, Number.MAX_SAFE_INTEGER + 1].map(value => ({ code: true, data: { ...usage, [field]: value } }))),
    { code: true, data: { ...usage, unlimited_quota: 0 } },
    { code: true, data: { ...usage, user_quota: { total_available: 100 } } },
  ]
  for (const payload of bad) {
    await withServer(() => Response.json(payload), async base => {
      await safeFailure(() => queryKeyUsage({ baseURL: base, credential: auth(base).key }), "upstream")
    })
  }
})

test("four native protocol paths preserve raw payloads, beta query and streaming responses", async () => {
  const cases = [
    ["/v1/chat/completions", { model: "chat", messages: [{ role: "user", content: "hi" }], stream: true }, null],
    ["/v1/responses", { model: "responses", input: "hi", stream: true }, null],
    ["/v1/messages?beta=true", { model: "messages", messages: [{ role: "user", content: "hi" }], max_tokens: 8, stream: true }, "x-api-key"],
    ["/v1beta/models/gemini:streamGenerateContent?alt=sse", { contents: [{ parts: [{ text: "hi" }] }] }, "x-goog-api-key"],
  ]
  for (const [path, payload, nativeKey] of cases) {
    const body = JSON.stringify(payload)
    await withServer(async request => {
      const url = new URL(request.url)
      expect(`${url.pathname}${url.search}`).toBe(`/tenant${path}`)
      expect(request.method).toBe("POST")
      expect(await request.text()).toBe(body)
      expect(request.headers.get("authorization")).toBe(`Bearer ${API_KEY}`)
      expect(request.headers.get("anthropic-beta")).toBe("fixture-beta")
      if (nativeKey) expect(request.headers.get(nativeKey)).toBe(API_KEY)
      if (nativeKey === "x-api-key") expect(request.headers.get("anthropic-version")).toBe("2023-06-01")
      return new Response("data: fixture\n\n", { headers: { "content-type": "text/event-stream" } })
    }, async origin => {
      const base = `${origin}/tenant`
      const relay = createModelFetch(async () => auth(base), base)
      const response = await relay(`${base}${path}`, { method: "POST", body,
        headers: { "content-type": "application/json", "anthropic-beta": "fixture-beta" } })
      expect(response.bodyUsed).toBe(false)
      expect(response.body.locked).toBe(false)
      expect(response.headers.get("content-type")).toBe("text/event-stream")
      expect(await response.text()).toBe("data: fixture\n\n")
    })
  }
})

test("each model call reads the currently saved key rather than a loader snapshot", async () => {
  let current = API_KEY
  const received = []
  await withServer(request => {
    received.push(request.headers.get("authorization"))
    return new Response("ok")
  }, async base => {
    const relay = createModelFetch(async () => auth(base, current), base)
    await (await relay(`${base}/v1/chat/completions`, { method: "POST", body: "{}" })).text()
    current = "sk-replaced-fixture-key"
    await (await relay(`${base}/v1/chat/completions`, { method: "POST", body: "{}" })).text()
  })
  expect(received).toEqual([`Bearer ${API_KEY}`, "Bearer sk-replaced-fixture-key"])
})

test("multi-Key relay chooses the model route and rejects ambiguous requests without model IDs", async () => {
  const backup = `sk-${"b".repeat(48)}`
  const credential = updateCredential(importAPIKeys([
    { id: 7, name: "primary", apiKey: API_KEY },
    { id: 8, name: "backup", apiKey: backup },
  ]), { modelRoutes: { primary: "id:7", backup: "id:8", gemini: "id:8" } })
  const received = []
  await withServer(request => {
    received.push({ path: new URL(request.url).pathname,
      authorization: request.headers.get("authorization"),
      gemini: request.headers.get("x-goog-api-key") })
    return new Response("ok")
  }, async base => {
    const saved = { type: "api", key: credential, metadata: { origin: base } }
    const relay = createModelFetch(async () => saved, base)
    await relay(`${base}/v1/chat/completions`, { method: "POST", body: JSON.stringify({ model: "primary" }) })
    await relay(`${base}/v1/chat/completions`, { method: "POST", body: JSON.stringify({ model: "backup" }) })
    await relay(`${base}/v1beta/models/gemini:generateContent`, { method: "POST", body: "{}" })
    await expect(relay(`${base}/v1/chat/completions`, { method: "POST", body: "{}" }))
      .rejects.toThrow("缺少有效的 model")
  })
  expect(received).toEqual([
    { path: "/v1/chat/completions", authorization: `Bearer ${API_KEY}`, gemini: null },
    { path: "/v1/chat/completions", authorization: `Bearer ${backup}`, gemini: null },
    { path: "/v1beta/models/gemini:generateContent", authorization: `Bearer ${backup}`, gemini: backup },
  ])
})

test("origin, base path, userinfo, fragment and non-model destinations are rejected before network", async () => {
  let requests = 0
  await withServer(() => { requests++; return new Response("unexpected") }, async origin => {
    const base = `${origin}/tenant`
    const relay = createModelFetch(async () => auth(base), base)
    for (const target of [
      "https://elsewhere.invalid/tenant/v1/messages", `${origin}/v1/messages`,
      `${origin}/tenant-other/v1/messages`, `${base}/api/user/self`, `${base}/v1/models`,
      `${base}/v1/audio/transcriptions`, `${base}/v1/messages/anything`,
      `${base}/v1/messages#fragment`, `${origin.replace("http://", "http://user:secret@")}/tenant/v1/messages`,
      `${base}/v1beta/models/a%2fb:generateContent`, `${base}/v1beta/models/a%5cb:generateContent`,
    ]) await safeFailure(() => relay(target, { method: "POST", body: "{}" }), "config")
    expect(requests).toBe(0)
  })
})

test("missing API key, wrong auth type and mismatched saved origin never send credentials", async () => {
  let requests = 0
  await withServer(() => { requests++; return new Response("unexpected") }, async base => {
    const patOnly = JSON.stringify({ version: 2, accessToken: PAT, wafCookies: new CookieJar().serializeSync() })
    for (const saved of [{ type: "oauth", key: auth(base).key, metadata: { origin: base } },
      auth("https://elsewhere.invalid"), { type: "api", key: patOnly, metadata: { origin: base } }, undefined]) {
      const relay = createModelFetch(async () => saved, base)
      try {
        await relay(`${base}/v1/messages`, { method: "POST", body: "{}" })
        throw new Error("expected auth rejection")
      } catch (error) {
        expect(error.name).toBe("AnyRouterError")
        expect(error.message).not.toContain(PAT)
      }
    }
    expect(requests).toBe(0)
  })
})

test("request input strips foreign credential headers and query while retaining native headers and body", async () => {
  await withServer(async request => {
    expect(new URL(request.url).search).toBe("?beta=true&alt=sse")
    expect(request.headers.get("authorization")).toBe(`Bearer ${API_KEY}`)
    expect(request.headers.get("x-api-key")).toBe(API_KEY)
    expect(request.headers.get("x-goog-api-key")).toBeNull()
    for (const name of ["cookie", "proxy-authorization", "new-api-user", "x-forwarded-host", "x-anyrouter-account-model"]) {
      expect(request.headers.get(name)).toBeNull()
    }
    expect(request.headers.get("anthropic-beta")).toBe("native-beta")
    expect(request.headers.get("anthropic-version")).toBe("2023-06-01")
    expect(await request.text()).toBe("{\"model\":\"messages\"}")
    return new Response("ok")
  }, async base => {
    const saved = auth(base)
    const jar = new CookieJar()
    jar.setCookieSync("private=saved-waf-secret; Path=/", base)
    saved.key = JSON.stringify({ ...JSON.parse(saved.key), wafCookies: jar.serializeSync() })
    const relay = createModelFetch(async () => saved, base)
    const input = new Request(`${base}/v1/messages?key=foreign&API_KEY=foreign&access_token=foreign&token=foreign&authorization=foreign&beta=true&alt=sse`, {
      method: "POST", body: "{\"model\":\"messages\"}", headers: {
        authorization: "Bearer gateway-secret", cookie: "private=gateway-secret", "x-api-key": "gateway-secret",
        "x-goog-api-key": "gateway-secret", "proxy-authorization": "gateway-secret", "new-api-user": "123",
        "x-forwarded-host": "elsewhere.invalid", "x-anyrouter-account-model": "internal",
        "anthropic-beta": "native-beta", "content-type": "application/json",
      },
    })
    expect(await (await relay(input)).text()).toBe("ok")
  })
})

test("responses transform opts into string bodies only and leaves other protocols and streams intact", async () => {
  const received = []
  const transformed = []
  await withServer(async request => {
    received.push([new URL(request.url).pathname, await request.text()])
    return new Response("ok")
  }, async base => {
    const relay = createModelFetch(async () => auth(base), base, { responsesTransform: body => {
      transformed.push(body)
      return "{\"input\":\"transformed\"}"
    } })
    for (const path of ["/v1/responses", "/v1/responses/compact", "/v1/chat/completions", "/v1/messages", "/v1beta/models/gemini:countTokens"]) {
      await (await relay(`${base}${path}`, { method: "POST", body: "{\"input\":\"native\"}" })).text()
    }
    const stream = new ReadableStream({ start(controller) {
      controller.enqueue(new TextEncoder().encode("native stream")); controller.close()
    } })
    await (await relay(`${base}/v1/responses`, { method: "POST", body: stream, duplex: "half" })).text()
  })
  expect(transformed).toEqual(["{\"input\":\"native\"}", "{\"input\":\"native\"}"])
  expect(received).toEqual([
    ["/v1/responses", "{\"input\":\"transformed\"}"], ["/v1/responses/compact", "{\"input\":\"transformed\"}"],
    ["/v1/chat/completions", "{\"input\":\"native\"}"], ["/v1/messages", "{\"input\":\"native\"}"],
    ["/v1beta/models/gemini:countTokens", "{\"input\":\"native\"}"], ["/v1/responses", "native stream"],
  ])
})

test("model POST is issued exactly once and upstream redirect never receives credentials", async () => {
  let posts = 0
  let redirected = 0
  await withServer(() => { redirected++; return new Response("must not be reached") }, async foreign => {
    await withServer(request => {
      posts++
      expect(request.method).toBe("POST")
      return new Response(null, { status: 307, headers: { location: `${foreign}/v1/messages` } })
    }, async base => {
      const relay = createModelFetch(async () => auth(base), base)
      const response = await relay(`${base}/v1/messages`, { method: "POST", body: "{}", redirect: "follow" })
      expect(response.status).toBe(307)
      expect(response.bodyUsed).toBe(false)
    })
  })
  expect(posts).toBe(1)
  expect(redirected).toBe(0)
})

test("HTTP model failures stay native and are not retried or buffered", async () => {
  let posts = 0
  await withServer(() => {
    posts++
    return new Response("native rejection", { status: 429 })
  }, async base => {
    const relay = createModelFetch(async () => auth(base), base)
    const response = await relay(`${base}/v1/responses`, { method: "POST", body: "{}" })
    expect(response.status).toBe(429)
    expect(response.bodyUsed).toBe(false)
    expect(await response.text()).toBe("native rejection")
  })
  expect(posts).toBe(1)
})

test("a response is available before its streaming body completes", async () => {
  let release
  const completion = new Promise(resolve => { release = resolve })
  const bytes = new TextEncoder()
  await withServer(() => new Response(new ReadableStream({ start(controller) {
    controller.enqueue(bytes.encode("first"))
    completion.then(() => {
      controller.enqueue(bytes.encode("last"))
      controller.close()
    })
  } }), { headers: { "content-type": "text/event-stream" } }), async base => {
    try {
      const relay = createModelFetch(async () => auth(base), base)
      const response = await Promise.race([
        relay(`${base}/v1/chat/completions`, { method: "POST", body: "{}" }),
        Bun.sleep(500).then(() => { throw new Error("relay buffered an unfinished stream") }),
      ])
      expect(response.bodyUsed).toBe(false)
      expect(response.body.locked).toBe(false)
      const reader = response.body.getReader()
      expect(new TextDecoder().decode((await reader.read()).value)).toBe("first")
      release()
      expect(new TextDecoder().decode((await reader.read()).value)).toBe("last")
      expect((await reader.read()).done).toBe(true)
    } finally { release() }
  })
})

test("pre-cancelled requests never reach the model endpoint", async () => {
  let requests = 0
  await withServer(() => { requests++; return new Response("unexpected") }, async base => {
    const controller = new AbortController()
    controller.abort(new Error(`secret ${API_KEY}`))
    const relay = createModelFetch(async () => auth(base), base)
    await safeFailure(() => relay(`${base}/v1/messages`, { method: "POST", body: "{}", signal: controller.signal }), "cancelled")
    expect(requests).toBe(0)
  })
})

test("cancellation of a Request input propagates safely without a POST retry", async () => {
  let arrived
  let release
  let posts = 0
  const received = new Promise(resolve => { arrived = resolve })
  const completion = new Promise(resolve => { release = resolve })
  await withServer(async () => {
    posts++; arrived(); await completion
    return new Response("late")
  }, async base => {
    const controller = new AbortController()
    const relay = createModelFetch(async () => auth(base), base)
    const pending = safeFailure(() => relay(new Request(`${base}/v1/messages`, {
      method: "POST", body: "{}", signal: controller.signal,
    })), "cancelled")
    try { await received; controller.abort(); await pending }
    finally { release() }
  })
  expect(posts).toBe(1)
})

test("network exceptions never expose upstream secrets and POST is not retried", async () => {
  let requests = 0
  const base = "https://anyrouter.top"
  const relay = createModelFetch(async () => auth(base), base, { fetcher: async () => {
    requests++
    throw new Error(`network diagnostic: ${API_KEY} ${PAT}`)
  } })
  await safeFailure(() => relay(`${base}/v1/chat/completions`, { method: "POST", body: "{}" }), "network")
  expect(requests).toBe(1)
})

test("explicit sampling restrictions stay in the magpie host-visible metadata", () => {
  const catalog = modelCatalog([{ id: "sampling", supported_endpoint_types: ["openai"], temperature: false }], "https://anyrouter.top")
  expect(catalog.sampling.temperature).toBe(false)
  expect(catalog.sampling.capabilities.temperature).toBe(false)
})
