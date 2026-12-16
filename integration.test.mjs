import { test, expect } from "bun:test"
import plugin from "./index.mjs"
import { importAPIKey, importAccessToken } from "./session.mjs"

const apiKey = `sk-${"a".repeat(48)}`
const otherKey = `sk-${"b".repeat(48)}`
const pat = `nap_${"p".repeat(43)}`
const user = { id: 42, username: "fixture", email: "fixture@example.test", quota: 12500000, used_quota: 2500000 }
const models = { data: [
  { id: "fixture-chat", supported_endpoint_types: ["openai"] },
  { id: "fixture-responses", supported_endpoint_types: ["openai-response"] },
  { id: "fixture-claude", supported_endpoint_types: ["anthropic"] },
  { id: "fixture-gemini", supported_endpoint_types: ["gemini"] },
] }
const tokenUsage = { code: true, data: { name: "fixture-key", total_granted: 2500000,
  total_used: 1500000, total_available: 1000000, unlimited_quota: false, expires_at: 0 } }

async function fixture(run, overrides = {}) {
  const seen = []
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(request) {
    const url = new URL(request.url)
    seen.push({ path: url.pathname, method: request.method, authorization: request.headers.get("Authorization"),
      cookie: request.headers.get("Cookie"), body: request.method === "POST" ? await request.text() : undefined })
    if (overrides[url.pathname]) return overrides[url.pathname](request, seen)
    if (url.pathname === "/v1/models") return Response.json(models)
    if (url.pathname === "/api/usage/token/") return Response.json(tokenUsage)
    if (url.pathname === "/api/user/self") return Response.json({ success: true, data: user })
    if (url.pathname === "/api/token/") return Response.json({ success: true, data: { items: [
      { id: 7, name: "coding", status: 1, expired_time: -1, remain_quota: 0, unlimited_quota: true },
    ] } })
    const reveal = /^\/api\/token\/(\d+)\/key$/.exec(url.pathname)
    if (reveal && request.method === "POST") {
      return Response.json({ success: true, data: { key: reveal[1] === "8" ? otherKey : apiKey } })
    }
    if (url.pathname === "/api/log/self/stat") return Response.json({ success: true, data: { quota: 300000 } })
    if (url.pathname === "/api/user/checkin") return Response.json({ success: true,
      data: { enabled: false, stats: { checked_in_today: false } } })
    if (url.pathname.startsWith("/v1/") || url.pathname.startsWith("/v1beta/")) {
      return new Response('data: {"delta":"fixture"}\n\ndata: [DONE]\n\n',
        { headers: { "Content-Type": "text/event-stream" } })
    }
    return new Response("unexpected", { status: 404 })
  } })
  const baseURL = `http://127.0.0.1:${server.port}`
  const store = { auth: undefined }
  const hooks = await plugin.server({ client: { auth: { set: async ({ body }) => { store.auth = body } } },
    magpie: { cardActions: true } }, { baseURL })
  try { await run({ hooks, baseURL, store, seen }) }
  finally { await server.stop(true) }
}

function keyMethod(hooks) {
  return hooks.auth.methods.find(method => method.prompts?.some(prompt => prompt.key === "apiKey"))
}

function patKeyMethod(hooks) {
  return hooks.auth.methods.find(method => method.prompts?.some(prompt => prompt.key === "keyName"))
}

async function patLogin(hooks, store, inputs) {
  const flow = await patKeyMethod(hooks).authorize(inputs)
  if (flow.type === "failed") return flow
  const result = await flow.callback()
  if (result.type === "success") store.auth = { type: "api", key: result.key, metadata: result.metadata }
  return result
}

async function login(hooks, store, inputs) {
  const flow = await keyMethod(hooks).authorize(inputs)
  if (flow.type === "failed") return flow
  const result = await flow.callback()
  if (result.type === "success") store.auth = { type: "api", key: result.key, metadata: result.metadata }
  return result
}

test("API Key-only import discovers usable models without any dashboard credential", async () => {
  await fixture(async ({ hooks, store, seen }) => {
    const result = await login(hooks, store, { apiKey, label: "coding" })
    expect(result.type).toBe("success")
    expect(JSON.parse(result.key).apiKey).toBe(apiKey)
    expect(JSON.parse(result.key).accessToken).toBeUndefined()
    expect(JSON.stringify(result.metadata)).not.toContain(apiKey)
    expect(result.metadata.email).toBe("coding")
    expect(seen.map(row => row.path)).toEqual(["/v1/models"])
    expect(seen[0].authorization).toBe(`Bearer ${apiKey}`)
  })
})

test("combined import separates PAT verification from API Key model discovery", async () => {
  await fixture(async ({ hooks, store, seen }) => {
    const result = await login(hooks, store, { apiKey, accessToken: pat })
    expect(result.type).toBe("success")
    expect(result.metadata.userId).toBe("42")
    expect(seen.find(row => row.path === "/v1/models").authorization).toBe(`Bearer ${apiKey}`)
    expect(seen.find(row => row.path === "/api/user/self").authorization).toBe(`Bearer ${pat}`)
    expect(JSON.stringify(result.metadata)).not.toContain(pat)
  })
})

test("invalid model Key is not saved, even when the optional PAT is valid", async () => {
  await fixture(async ({ hooks, store }) => {
    const result = await login(hooks, store, { apiKey, accessToken: pat })
    expect(result.type).toBe("failed")
    expect(store.auth).toBeUndefined()
    expect(result.error).not.toContain(apiKey)
    expect(result.error).not.toContain(pat)
  }, { "/v1/models": () => Response.json({ error: { message: "invalid key" } }, { status: 401 }) })
})

test("PAT-only accounts expose a diagnostic instead of a silent empty model list", async () => {
  await fixture(async ({ hooks, baseURL, store, seen }) => {
    store.auth = { type: "api", key: importAccessToken(pat), metadata: { origin: baseURL, userId: "42" } }
    await expect(hooks.provider.models({ models: {} }, { auth: store.auth }))
      .rejects.toThrow("缺少模型 API Key")
    await expect(hooks.auth.loader(async () => store.auth)).rejects.toThrow("API Key")
    expect(seen).toEqual([])
  })
})

test("a Key with no supported text model reports why model discovery is empty", async () => {
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey), metadata: { origin: baseURL, apiKeyId: "fixture" } }
    await expect(hooks.provider.models({ models: {} }, { auth: store.auth }))
      .rejects.toThrow("没有可调用的文本模型")
  }, { "/v1/models": () => Response.json({ data: [
    { id: "image-only", supported_endpoint_types: ["image-generation"] },
  ] }) })
})

test("magpie model discovery maps actual endpoint metadata to native protocol adapters", async () => {
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey), metadata: { origin: baseURL, apiKeyId: "fixture" } }
    const catalog = await hooks.provider.models({ models: {} }, { auth: store.auth })
    expect(Object.keys(catalog)).toEqual(models.data.map(model => model.id))
    expect(catalog["fixture-chat"].api.npm).toBe("@ai-sdk/openai-compatible")
    expect(catalog["fixture-responses"].api.npm).toBe("@ai-sdk/openai")
    expect(catalog["fixture-claude"].api.npm).toBe("@ai-sdk/anthropic")
    expect(catalog["fixture-gemini"].api.url).toBe(`${baseURL}/v1beta`)
  })
})

test("magpie loader forwards streamed model calls and uses the freshly saved Key", async () => {
  await fixture(async ({ hooks, baseURL, store, seen }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey, pat), metadata: { origin: baseURL, apiKeyId: "fixture" } }
    const loader = await hooks.auth.loader(async () => store.auth)
    store.auth = { ...store.auth, key: importAPIKey(otherKey, pat) }
    const body = JSON.stringify({ model: "fixture-chat", messages: [{ role: "user", content: "fixture" }], stream: true })
    const response = await loader.fetch(`${baseURL}/v1/chat/completions`, { method: "POST", body,
      headers: { "Content-Type": "application/json", Authorization: "Bearer client-secret", Cookie: "client=secret" } })
    expect(response.bodyUsed).toBe(false)
    expect(await response.text()).toContain("[DONE]")
    expect(seen).toHaveLength(1)
    expect(seen[0].authorization).toBe(`Bearer ${otherKey}`)
    expect(seen[0].cookie).toBeNull()
    expect(seen[0].body).toBe(body)
  })
})

test("multiple manually imported Keys are discovered together and each model uses its routed Key", async () => {
  const firstModels = { data: [
    { id: "fixture-chat", supported_endpoint_types: ["openai"] },
    { id: "shared-model", supported_endpoint_types: ["openai"] },
  ] }
  const secondModels = { data: [
    { id: "backup-chat", supported_endpoint_types: ["openai"] },
    { id: "shared-model", supported_endpoint_types: ["openai"] },
  ] }
  const keyFrom = request => Response.json(
    request.headers.get("Authorization") === `Bearer ${apiKey}` ? firstModels : secondModels)
  await fixture(async ({ hooks, baseURL, store, seen }) => {
    const result = await login(hooks, store, { apiKey: `${apiKey}\n${otherKey}`, label: "pool" })
    expect(result.type).toBe("success")
    expect(JSON.parse(result.key).apiKeys).toHaveLength(2)
    expect(result.metadata.apiKeyId.split(",")).toHaveLength(2)
    expect(Object.keys(JSON.parse(result.key).modelRoutes))
      .toEqual(["fixture-chat", "shared-model", "backup-chat"])
    expect(seen.filter(row => row.path === "/v1/models").map(row => row.authorization))
      .toEqual([`Bearer ${apiKey}`, `Bearer ${otherKey}`])

    const catalog = await hooks.provider.models({ models: {} }, { auth: store.auth })
    expect(Object.keys(catalog)).toEqual(["fixture-chat", "shared-model", "backup-chat"])
    const saved = JSON.parse(store.auth.key)
    expect(saved.modelRoutes["fixture-chat"]).toBe("key:" + saved.modelRoutes["fixture-chat"].slice(4))
    expect(saved.modelRoutes["fixture-chat"]).toBe(saved.modelRoutes["shared-model"])
    expect(saved.modelRoutes["backup-chat"]).not.toBe(saved.modelRoutes["shared-model"])

    const loader = await hooks.auth.loader(async () => store.auth)
    seen.length = 0
    await loader.fetch(`${baseURL}/v1/chat/completions`, { method: "POST",
      body: JSON.stringify({ model: "fixture-chat", messages: [] }) })
    await loader.fetch(`${baseURL}/v1/chat/completions`, { method: "POST",
      body: JSON.stringify({ model: "backup-chat", messages: [] }) })
    expect(seen.map(row => row.authorization)).toEqual([`Bearer ${apiKey}`, `Bearer ${otherKey}`])
  }, { "/v1/models": keyFrom })
})

test("API Key-only usage reports the key quota rather than inventing account balance", async () => {
  await fixture(async ({ hooks, baseURL, store, seen }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey), metadata: { origin: baseURL, apiKeyId: "fixture", email: "key" } }
    const result = await hooks.auth.usage(async () => store.auth)
    expect(result.balance).toBe("$2.00")
    expect(result.windows.find(window => window.name === "API Key 余额").balance).toBe(2)
    expect(result.windows.find(window => window.name === "余额提醒").display).toContain("低")
    expect(seen.map(row => row.path)).toEqual(["/api/usage/token/"])
    expect(result.signIn).toBe("kept")
  })
})

test("multi-Key usage keeps one failed wallet visible and sums the remaining finite balances", async () => {
  let failSecond = true
  await fixture(async ({ hooks, baseURL, store, seen }) => {
    const result = await login(hooks, store, { apiKey: `${apiKey}\n${otherKey}`, label: "pool" })
    expect(result.type).toBe("success")
    const usage = await hooks.auth.usage(async () => store.auth)
    expect(usage.balance).toBe("$2.00")
    expect(usage.plan).toBe("2 个模型 API Key")
    expect(usage.windows.find(window => window.name === "多 Key 用量").display).toContain("1/2")
    expect(usage.windows.find(window => window.name === "Key #2 用量").display)
      .toContain("不可用")
    expect(seen.filter(row => row.path === "/api/usage/token/").map(row => row.authorization))
      .toEqual([`Bearer ${apiKey}`, `Bearer ${otherKey}`])

    failSecond = false
    const complete = await hooks.auth.usage(async () => store.auth)
    expect(complete.balance).toBe("$3.00")
    expect(complete.windows.find(window => window.name === "模型 Key 合计余额"))
      .toEqual({ name: "模型 Key 合计余额", balance: 3, unit: "USD", display: "$3.00" })
    expect(complete.windows.find(window => window.name === "多 Key 用量").display).toContain("2/2")
  }, { "/api/usage/token/": request => request.headers.get("Authorization") === `Bearer ${otherKey}`
    ? failSecond ? new Response("failure", { status: 500 })
      : Response.json({ ...tokenUsage, data: { ...tokenUsage.data, total_available: 500000 } })
    : Response.json(tokenUsage) })
})

test("dashboard usage and check-in keep the model Key and PAT together", async () => {
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey, pat),
      metadata: { origin: baseURL, apiKeyId: "fixture", userId: "42", email: "combined" } }
    await hooks.auth.usage(async () => store.auth)
    let saved = JSON.parse(store.auth.key)
    expect(saved.apiKey).toBe(apiKey)
    expect(saved.accessToken).toBe(pat)
    const checked = await hooks.auth.checkin(async () => store.auth)
    expect(checked.outcome).toBe("failed")
    saved = JSON.parse(store.auth.key)
    expect(saved.apiKey).toBe(apiKey)
    expect(saved.accessToken).toBe(pat)
  })
})

test("an old PAT-only in-flight request cannot remove a newly saved model Key", async () => {
  let release, started
  const ready = new Promise(resolve => { started = resolve })
  const delayed = new Promise(resolve => { release = resolve })
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAccessToken(pat),
      metadata: { origin: baseURL, userId: "42", email: "fixture" } }
    const pending = hooks.auth.usage(async () => structuredClone(store.auth))
    await ready
    const newer = { ...store.auth, key: importAPIKey(apiKey, pat) }
    store.auth = newer
    release(Response.json({ success: true, data: user }))
    const result = await pending
    expect(result.error).toContain("已更新")
    expect(JSON.parse(store.auth.key).apiKey).toBe(apiKey)
    expect(JSON.parse(store.auth.key).accessToken).toBe(pat)
  }, {
    "/api/user/self": async () => {
      started()
      return delayed
    },
  })
})

test("an unlimited Key with unavailable owner quota never displays a fabricated zero balance", async () => {
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey), metadata: { origin: baseURL, apiKeyId: "fixture" } }
    const result = await hooks.auth.usage(async () => store.auth)
    expect(result.balance).toBeUndefined()
    expect(result.windows.some(window => window.balance !== undefined)).toBe(false)
    expect(result.plan).toContain("无限")
  }, { "/api/usage/token/": () => Response.json({ ...tokenUsage,
    data: { ...tokenUsage.data, total_available: 0, unlimited_quota: true } }) })
})

test("Key quota and its owner quota form one effective wallet, not an inflated sum", async () => {
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey), metadata: { origin: baseURL, apiKeyId: "fixture" } }
    const result = await hooks.auth.usage(async () => store.auth)
    expect(result.balance).toBe("$1.00")
    expect(result.windows.filter(window => window.balance !== undefined && window.aside !== true))
      .toEqual([{ name: "可调用余额", balance: 1, unit: "USD", display: "$1.00" }])
  }, { "/api/usage/token/": () => Response.json({ ...tokenUsage,
    data: { ...tokenUsage.data, user_quota: { total_available: 500000, total_used: 2500000 } } } ) })
})

test("an optional PAT expiration does not disable an otherwise valid model Key", async () => {
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey, pat), metadata: { origin: baseURL, apiKeyId: "fixture", userId: "42" } }
    const result = await hooks.auth.usage(async () => store.auth)
    expect(result.balance).toBe("$2.00")
    expect(result.signIn).toBe("kept")
    expect(result.windows.find(window => window.name === "PAT 账号监控").display).toContain("令牌")
    const loader = await hooks.auth.loader(async () => store.auth)
    expect((await loader.fetch(`${baseURL}/v1/responses`, { method: "POST", body: "{}" })).status).toBe(200)
  }, { "/api/user/self": () => Response.json({ success: false }, { status: 401 }) })
})

test("card actions are capability-gated and diagnosis never performs a paid model call", async () => {
  await fixture(async ({ hooks, baseURL, store, seen }) => {
    store.auth = { type: "api", key: importAPIKey(apiKey), metadata: { origin: baseURL, apiKeyId: "fixture" } }
    const result = await hooks.auth.usage(async () => store.auth)
    expect(result.actions.map(action => action.id)).toEqual(["console", "models", "diagnose"])
    const diagnosis = await hooks.auth.action(async () => store.auth, undefined, { id: "diagnose" })
    expect(diagnosis.message).toContain("4")
    expect(seen.every(row => row.method === "GET")).toBe(true)
    const oldHooks = await plugin.server({ client: { auth: { set: async () => {} } } }, { baseURL })
    expect((await oldHooks.auth.usage(async () => store.auth)).actions).toBeUndefined()
  })
})

test("monitor-only authentication still preserves legacy wallet and daily spend contracts", async () => {
  await fixture(async ({ hooks, baseURL, store }) => {
    store.auth = { type: "api", key: importAccessToken(pat), metadata: { origin: baseURL, userId: "42" } }
    const result = await hooks.auth.usage(async () => store.auth)
    expect(result.balance).toBe("$25.00")
    expect(result.windows[1].balance).toBe(25)
    expect(result.windows[2].display).toContain("$0.60")
    expect(result.windows.find(window => window.name === "查询时间")).toBeDefined()
  })
})

test("optional PAT verification failures preserve a verified model Key at import", async () => {
  await fixture(async ({ hooks, store }) => {
    const result = await login(hooks, store, { apiKey, accessToken: pat })
    expect(result.type).toBe("success")
    expect(JSON.parse(result.key).apiKey).toBe(apiKey)
    expect(result.metadata.userId).toBeUndefined()
    expect(result.metadata.monitoringWarning).toContain("令牌")
  }, { "/api/user/self": () => Response.json({ success: false }, { status: 401 }) })
})

test("account settlement compares keys and origins, not display names", async () => {
  await fixture(async ({ hooks, baseURL }) => {
    const original = { type: "api", key: importAPIKey(apiKey), metadata: { origin: baseURL, email: "coding" } }
    const sameKeyRenamed = { ...original, metadata: { origin: baseURL, email: "renamed" } }
    const differentKeySameName = { ...original, key: importAPIKey(otherKey) }
    expect(hooks.auth.same(original, sameKeyRenamed)).toBe(true)
    expect(hooks.auth.same(original, differentKeySameName)).toBe(false)
    expect(hooks.auth.same(original, { ...original, metadata: { origin: "https://elsewhere.invalid", email: "coding" } })).toBe(false)
  })
})

test("re-signing in with replacement Keys keeps the same PAT account identity", async () => {
  await fixture(async ({ hooks, baseURL }) => {
    const original = { type: "api", key: importAPIKey(apiKey, pat),
      metadata: { origin: baseURL, userId: "42", email: "coding" } }
    const replacement = { type: "api", key: importAPIKey(otherKey, pat),
      metadata: { origin: baseURL, userId: "42", email: "renamed" } }
    expect(hooks.auth.same(original, replacement)).toBe(true)
  })
})

test("PAT reads the account's own model Key instead of asking for one", async () => {
  await fixture(async ({ hooks, store, seen }) => {
    const result = await patLogin(hooks, store, { accessToken: pat })
    expect(result.type).toBe("success")
    expect(JSON.parse(result.key).apiKey).toBe(apiKey)
    expect(JSON.parse(result.key).accessToken).toBe(pat)
    expect(result.metadata.userId).toBe("42")
    expect(result.metadata.apiKeyId).toBeDefined()
    expect(result.metadata.keyName).toBe("coding")
    expect(seen.map(row => `${row.method} ${row.path}`)).toEqual([
      "GET /api/user/self", "GET /api/token/", "POST /api/token/7/key", "GET /v1/models",
    ])
  })
})

test("multiple usable Keys are all imported and routed by model", async () => {
  const list = () => Response.json({ success: true, data: { items: [
    { id: 7, name: "coding", status: 1, expired_time: -1, remain_quota: 0, unlimited_quota: true },
    { id: 8, name: "Second", status: 1, expired_time: -1, remain_quota: 0, unlimited_quota: true },
  ] } })
  await fixture(async ({ hooks, store, seen }) => {
    const result = await patLogin(hooks, store, { accessToken: pat })
    expect(result.type).toBe("success")
    const saved = JSON.parse(result.key)
    expect(saved.apiKey).toBe(apiKey)
    expect(saved.apiKeys.map(entry => entry.apiKey)).toEqual([apiKey, otherKey])
    expect(result.metadata.keyCount).toBe(2)
    expect(result.metadata.keyNames).toBe("coding,Second")
    expect(seen.some(row => row.path === "/api/token/7/key")).toBe(true)
    expect(seen.some(row => row.path === "/api/token/8/key")).toBe(true)
    expect(seen.filter(row => row.path === "/v1/models").map(row => row.authorization))
      .toEqual([`Bearer ${apiKey}`, `Bearer ${otherKey}`])
  }, { "/api/token/": list })
})

test("expired, exhausted and disabled Keys are never auto-selected", async () => {
  const list = () => Response.json({ success: true, data: { items: [
    { id: 1, name: "expired", status: 1, expired_time: 1, remain_quota: 0, unlimited_quota: true },
    { id: 2, name: "empty", status: 1, expired_time: -1, remain_quota: 0, unlimited_quota: false },
    { id: 3, name: "disabled", status: 2, expired_time: -1, remain_quota: 0, unlimited_quota: true },
    { id: 8, name: "live", status: 1, expired_time: -1, remain_quota: 500000, unlimited_quota: false },
  ] } })
  await fixture(async ({ hooks, store }) => {
    const result = await patLogin(hooks, store, { accessToken: pat })
    expect(result.type).toBe("success")
    expect(JSON.parse(result.key).apiKey).toBe(otherKey)
  }, { "/api/token/": list })
})

test("a PAT without key scopes names the permissions it needs", async () => {
  await fixture(async ({ hooks, store }) => {
    const result = await patLogin(hooks, store, { accessToken: pat })
    expect(result.type).toBe("failed")
    expect(result.error).toContain("api_key:read")
    expect(result.error).toContain("api_key:reveal")
    expect(store.auth).toBeUndefined()
  }, { "/api/token/": () => Response.json({ success: false, code: "ACCESS_TOKEN_SCOPE_DENIED", message: "denied" }, { status: 403 }) })
})
