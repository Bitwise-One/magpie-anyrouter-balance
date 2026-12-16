import { test, expect } from "bun:test"
import { CookieJar } from "tough-cookie"
import plugin from "./index.mjs"
import { AnyRouterError, beijingDayRange, checkIn, credentialAPIKeys, formatUSD, importAPIKey,
  importAPIKeys, importAccessToken, mergeCredential, queryBalance, queryModelKeys, queryUsage,
  resolveCredentialAPIKey, updateCredential } from "./session.mjs"

const ARG = "0123456789abcdef0123456789abcdef01234567"
const SOLUTION = "d2c7186598ab1a508a4f6064e4fa746323ab17c6"
const WAF_COOKIE = "acw_sc__v2"
const challenge = `<html><script>var arg1 = '${ARG}';</script></html>`
const user = { id: 42, username: "fixture", quota: 12500000, used_quota: 2500000 }
const json = data => Response.json(data)

function cookieValues(header) {
  return Object.fromEntries(header.split("; ").map(pair => {
    const at = pair.indexOf("=")
    return [pair.slice(0, at), pair.slice(at + 1)]
  }))
}

async function withServer(handler, run) {
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: handler })
  try { await run(`http://127.0.0.1:${server.port}`) }
  finally { await server.stop(true) }
}

function credential(fill = "a") { return importAccessToken(`nap_${fill.repeat(43)}`) }

const API_KEY = `sk-${"k".repeat(48)}`

function stored(base) {
  return { type: "api", key: credential(),
    metadata: { origin: base, userId: "42", email: "fixture", userAgent: "fixture-browser" },
    extra: { keep: "consumer-owned" } }
}

async function hooks(base, store) {
  return plugin.server({ client: { auth: { set: async ({ body }) => { store.auth = body } } } }, { baseURL: base })
}


test("known challenge merges rotating cookies without losing the login session", async () => {
  const seen = []
  const result = await queryBalance({ credential: credential(),
    userId: "42", fetcher: async (url, init) => {
      seen.push({ method: init.method, url, cookie: cookieValues(init.headers.get("Cookie")) })
      if (seen.length === 1) {
        const headers = new Headers({ "X-Tengine-Error": "denied by http_custom" })
        headers.append("Set-Cookie", "acw_tc=fresh; Path=/; Secure")
        headers.append("Set-Cookie", "cdn_sec_tc=fresh-cdn; Path=/; Secure")
        return new Response(challenge, { headers })
      }
      return json({ success: true, data: user })
    } })
  expect(seen.map(e => e.method)).toEqual(["GET", "GET"])
  expect(seen.map(e => new URL(e.url).pathname)).toEqual(["/api/user/self", "/api/user/self"])
  expect(seen[1].cookie).toEqual({ acw_tc: "fresh", cdn_sec_tc: "fresh-cdn", [WAF_COOKIE]: SOLUTION })
  const jar = CookieJar.deserializeSync(JSON.parse(result.credential).wafCookies)
  expect(cookieValues(jar.getCookieStringSync("https://anyrouter.top/api/user/self"))).toEqual(seen[1].cookie)
})

test("cookie expiry, deletion and domain/path scope survive persisted state", async () => {
  const result = await queryBalance({ credential: credential(), userId: "42",
    fetcher: async () => {
      const headers = new Headers()
      headers.append("Set-Cookie", "obsolete=; Max-Age=0; Path=/")
      headers.append("Set-Cookie", "foreign=wrong; Domain=elsewhere.test; Path=/")
      headers.append("Set-Cookie", "private=value; Path=/elsewhere")
      headers.append("Set-Cookie", "acw_tc=rotated; Path=/; Secure")
      return new Response(JSON.stringify({ success: true, data: user }), { headers })
    } })
  const jar = CookieJar.deserializeSync(JSON.parse(result.credential).wafCookies)
  expect(cookieValues(jar.getCookieStringSync("https://anyrouter.top/api/user/self"))).toEqual({ acw_tc: "rotated" })
  expect(jar.getCookieStringSync("https://elsewhere.test/api/user/self")).toBe("")
})

test("repeated known challenges are bounded and unknown challenges are not retried", async () => {
  for (const [body, attempts] of [[challenge, 3], ["<html>interactive verification</html>", 1]]) {
    let count = 0
    try {
      await queryBalance({ credential: credential(), userId: "42", fetcher: async () => {
        count++
        return new Response(body, { headers: { "X-Tengine-Error": "denied by http_custom" } })
      } })
      throw new Error("expected rejection")
    } catch (error) {
      expect(error).toBeInstanceOf(AnyRouterError)
      expect(error.kind).toBe("waf")
      expect(error.message).not.toContain("<html>")
      expect(count).toBe(attempts)
    }
  }
})

test("unknown HTML 401 is not misclassified as an expired account", async () => {
  try {
    await queryBalance({ credential: credential(), userId: "42",
      fetcher: async () => new Response("<html>gateway login</html>", { status: 401 }) })
    throw new Error("expected rejection")
  } catch (error) {
    expect(error.kind).toBe("waf")
  }
})

test("invalid or unconfirmed balances cannot become a successful zero balance", async () => {
  for (const payload of [{ success: false, data: user }, { success: true, data: { ...user, quota: undefined } },
    { success: true, data: { ...user, quota: true } }, { success: true, data: { ...user, id: 43 } },
    { success: true, data: { ...user, quota: Number.MAX_SAFE_INTEGER + 1 } }]) {
    await expect(queryBalance({ credential: credential(), userId: "42",
      fetcher: async () => json(payload) })).rejects.toBeInstanceOf(AnyRouterError)
  }
  const result = await queryBalance({ credential: credential(), userId: "42",
    fetcher: async () => json({ success: true, data: { ...user, quota: 0, used_quota: 0 } }) })
  expect(formatUSD(result.user.quota)).toBe("$0.00")
})

test("currency preserves single-quota precision and negative credit", () => {
  expect(formatUSD(1)).toBe("$0.000002")
  expect(formatUSD(-1)).toBe("-$0.000002")
  expect(formatUSD(12500000)).toBe("$25.00")
})

test("credential merge keeps model Key and PAT when an old snapshot only carries the PAT", () => {
  const pat = `nap_${"p".repeat(43)}`
  const current = importAPIKey(API_KEY, pat)
  const oldSnapshot = importAccessToken(pat)
  const merged = JSON.parse(mergeCredential(current, oldSnapshot))
  expect(merged.apiKey).toBe(API_KEY)
  expect(merged.accessToken).toBe(pat)
})

test("one credential stores multiple model Keys and resolves each model route", () => {
  const backup = `sk-${"b".repeat(48)}`
  const credential = importAPIKeys([
    { id: 7, name: "coding", apiKey: API_KEY },
    { id: 8, name: "backup", apiKey: backup },
  ])
  const saved = JSON.parse(credential)
  expect(saved.version).toBe(2)
  expect(saved.apiKey).toBe(API_KEY)
  expect(saved.apiKeys.map(entry => entry.name)).toEqual(["coding", "backup"])
  const routed = updateCredential(credential, { modelRoutes: {
    coding: "id:7",
    backup: "id:8",
  } })
  expect(resolveCredentialAPIKey(routed, "coding").apiKey).toBe(API_KEY)
  expect(resolveCredentialAPIKey(routed, "backup").apiKey).toBe(backup)
  expect(credentialAPIKeys(routed)).toHaveLength(2)
})

test("model Key listing follows all pages and rejects incomplete totals", async () => {
  const seen = []
  const result = await queryModelKeys({ credential: credential(), userId: "42",
    fetcher: async value => {
      const url = new URL(value)
      seen.push(Number(url.searchParams.get("p")))
      const page = Number(url.searchParams.get("p"))
      const rows = page === 1
        ? Array.from({ length: 100 }, (_, index) => ({
          id: index + 1, name: `key-${index + 1}`, status: 1, expired_time: -1,
          remain_quota: 0, unlimited_quota: true,
        }))
        : [{ id: 101, name: "key-101", status: 1, expired_time: -1,
          remain_quota: 0, unlimited_quota: true }]
      return json({ success: true, data: { items: rows, total: 101, page, page_size: 100 } })
    } })
  expect(result.keys).toHaveLength(101)
  expect(seen).toEqual([1, 2])

  await expect(queryModelKeys({ credential: credential(), userId: "42",
    fetcher: async value => {
      const page = Number(new URL(value).searchParams.get("p"))
      return json({ success: true, data: { items: page === 1 ? Array(100).fill({
        id: page, name: "fixture", status: 1, expired_time: -1,
        remain_quota: 0, unlimited_quota: true,
      }) : [], total: 101, page, page_size: 100 } })
    } })).rejects.toThrow("提前结束")
})

test("dashboard queries preserve the model Key while rotating WAF cookies", async () => {
  const pat = `nap_${"p".repeat(43)}`
  const result = await queryBalance({ credential: importAPIKey(API_KEY, pat), userId: "42",
    fetcher: async () => new Response(JSON.stringify({ success: true, data: user }), {
      headers: { "Set-Cookie": "acw_tc=rotated; Path=/; Secure" },
    }) })
  const saved = JSON.parse(result.credential)
  expect(saved.apiKey).toBe(API_KEY)
  expect(saved.accessToken).toBe(pat)
  expect(saved.wafCookies.cookies.some(cookie => cookie.key === "acw_tc" && cookie.value === "rotated")).toBe(true)
})

test("usage keeps the Bearer token stable while saving unrelated WAF cookies", async () => {
  const events = []
  await withServer(request => {
    if (new URL(request.url).pathname === "/api/log/self/stat") return json({ success: true, data: { quota: 300000 } })
    events.push(request.headers.get("Authorization"))
    return new Response(JSON.stringify({ success: true, data: user }), {
      headers: { "Set-Cookie": "session=rotated; Path=/" },
    })
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const getAuth = async () => structuredClone(store.auth)
    expect((await extension.auth.usage(getAuth)).balance).toContain("$25.00")
    expect(store.auth.extra).toEqual({ keep: "consumer-owned" })
    await extension.auth.usage(getAuth)
    const authorization = `Bearer ${JSON.parse(store.auth.key).accessToken}`
    expect(events).toEqual([authorization, authorization])
  })
})

test("changing service address refuses credential forwarding", async () => {
  let reached = false
  await withServer(() => { reached = true; return json({ success: true, data: user }) }, async base => {
    const store = { auth: stored("https://anyrouter.top") }
    const extension = await hooks(base, store)
    const result = await extension.auth.usage(async () => store.auth)
    expect(result.signIn).toBe("kept")
    expect(result.balance).toBeUndefined()
    expect(reached).toBe(false)
  })
})

test("only JSON authentication rejection marks usage as expired", async () => {
  await withServer(() => new Response(JSON.stringify({ success: false, message: "unauthorized" }), { status: 401 }), async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    expect((await extension.auth.usage(async () => store.auth)).signIn).toBe("expired")
  })
})

test("an old in-flight query cannot replace a newly imported login", async () => {
  let release, started
  const ready = new Promise(resolve => { started = resolve })
  const response = new Promise(resolve => { release = resolve })
  await withServer(request => {
    if (new URL(request.url).pathname === "/api/log/self/stat") return json({ success: true, data: { quota: 300000 } })
    started()
    return response
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const pending = extension.auth.usage(async () => structuredClone(store.auth))
    await ready
    const newer = { ...stored(base), key: credential("b") }
    store.auth = newer
    release(new Response(JSON.stringify({ success: true, data: user }), {
      headers: { "Set-Cookie": "session=old-rotated; Path=/" },
    }))
    const result = await pending
    expect(store.auth).toEqual(newer)
    expect(result.signIn).toBe("kept")
    expect(result.balance).toBeUndefined()
  })
})

test("check-in checks status, then submits once and reads the structured reward", async () => {
  const seen = []
  const result = await checkIn({ credential: credential(), userId: "42",
    fetcher: async (url, init) => {
      seen.push({ method: init.method, path: new URL(url).pathname,
        authorization: init.headers.get("Authorization") })
      if (new URL(url).pathname === "/api/user/checkin" && init.method === "GET") {
        return json({ success: true, data: { enabled: true, stats: { checked_in_today: false } } })
      }
      return json({ success: true, message: "Check-in successful", data: { quota_awarded: 12500000 } })
    } })
  expect(seen.map(e => [e.method, e.path])).toEqual([
    ["GET", "/api/user/checkin"], ["POST", "/api/user/checkin"],
  ])
  expect(seen[0].authorization).toBe(`Bearer ${JSON.parse(credential()).accessToken}`)
  expect(result.result.outcome).toBe("claimed")
  expect(result.result.credit).toBe(25)
})

test("disabled or already completed check-in never sends a mutation", async () => {
  for (const [status, outcome] of [
    [{ success: true, data: { enabled: false, stats: { checked_in_today: false } } }, "failed"],
    [{ success: true, data: { enabled: true, stats: { checked_in_today: true } } }, "done"],
  ]) {
    const methods = []
    const result = await checkIn({ credential: credential(), userId: "42",
      fetcher: async (_url, init) => { methods.push(init.method); return json(status) } })
    expect(result.result.outcome).toBe(outcome)
    expect(methods).toEqual(["GET"])
  }
})

test("denied or malformed check-in responses never claim a reward", async () => {
  for (const payload of [{ success: false, message: "签到失败" }, {}, [], { success: "true", message: "签到成功" }]) {
    let posts = 0
    await withServer(request => {
      if (request.method === "GET") return json({ success: true,
        data: { enabled: true, stats: { checked_in_today: false } } })
      posts++
      return json(payload)
    }, async base => {
      const store = { auth: stored(base) }
      const extension = await hooks(base, store)
      const result = await extension.auth.checkin(async () => structuredClone(store.auth))
      expect(result.outcome).toBe("failed")
      expect(result.credit).toBeUndefined()
      expect(posts).toBe(1)
    })
  }
})

test("POST WAF challenge reports captcha and never replays the check-in", async () => {
  const events = []
  await withServer(request => {
    events.push(request.method)
    if (request.method === "GET") return json({ success: true,
      data: { enabled: true, stats: { checked_in_today: false } } })
    return new Response(challenge + "TOKEN_DO_NOT_LOG", {
      headers: { "X-Tengine-Error": "denied by http_custom", "Set-Cookie": "acw_tc=post-token; Path=/" },
    })
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const result = await extension.auth.checkin(async () => structuredClone(store.auth))
    expect(result.outcome).toBe("captcha")
    expect(result.message).not.toContain("TOKEN_DO_NOT_LOG")
    expect(result.message).not.toContain("<html>")
    expect(events).toEqual(["GET", "POST"])
    expect(store.auth.extra).toEqual({ keep: "consumer-owned" })
    const cookies = CookieJar.deserializeSync(JSON.parse(store.auth.key).wafCookies)
    expect(cookies.getCookiesSync(`${base}/api/user/self`).find(cookie => cookie.key === "acw_tc")?.value)
      .toBe("post-token")
  })
})

test("preflight rejects an expired or unknown check-in status without posting", async () => {
  for (const [response, outcome] of [
    [() => new Response(JSON.stringify({ success: false, message: "unauthorized" }), { status: 401 }), "failed"],
    [() => json({ success: true, data: { enabled: true, stats: {} } }), "failed"],
    [() => json({ success: false, message_key: "Turnstile verification failed" }), "captcha"],
  ]) {
    const events = []
    await withServer(request => { events.push(request.method); return response() }, async base => {
      const store = { auth: stored(base) }
      const extension = await hooks(base, store)
      const result = await extension.auth.checkin(async () => store.auth)
      expect(result.outcome).toBe(outcome)
      expect(events).toEqual(["GET"])
    })
  }
})

test("explicit CAPTCHA on POST is reported rather than treated as retryable", async () => {
  const events = []
  await withServer(request => {
    events.push(request.method)
    return json(request.method === "GET"
      ? { success: true, data: { enabled: true, stats: { checked_in_today: false } } }
      : { success: false, message_key: "Turnstile verification failed" })
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    expect((await extension.auth.checkin(async () => store.auth)).outcome).toBe("captcha")
    expect(events).toEqual(["GET", "POST"])
  })
})

test("usage and concurrent check-in calls share the Bearer credential and submit once", async () => {
  let release, started
  const ready = new Promise(resolve => { started = resolve })
  const delayed = new Promise(resolve => { release = resolve })
  const events = []
  await withServer(request => {
    const pathname = new URL(request.url).pathname
    events.push({ method: request.method, pathname, authorization: request.headers.get("Authorization") })
    if (events.length === 1) { started(); return delayed }
    if (pathname === "/api/log/self/stat") return json({ success: true, data: { quota: 300000 } })
    if (pathname === "/api/user/checkin" && request.method === "GET") {
      return json({ success: true, data: { enabled: true, stats: { checked_in_today: false } } })
    }
    return json({ success: true, message: "Check-in successful", data: { quota_awarded: 12500000 } })
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const getAuth = async () => structuredClone(store.auth)
    const usage = extension.auth.usage(getAuth)
    await ready
    const first = extension.auth.checkin(getAuth)
    const second = extension.auth.checkin(getAuth)
    release(json({ success: true, data: user }))
    const results = await Promise.all([usage, first, second])
    expect(results[0].balance).toContain("$25.00")
    expect(results[1].outcome).toBe("claimed")
    expect(results[2].credit).toBe(25)
    expect(events.map(e => [e.method, e.pathname])).toEqual([
      ["GET", "/api/user/self"], ["GET", "/api/log/self/stat"],
      ["GET", "/api/user/checkin"], ["POST", "/api/user/checkin"],
    ])
    expect(events.every(e => e.authorization === `Bearer ${JSON.parse(store.auth.key).accessToken}`)).toBe(true)
    expect(store.auth.extra).toEqual({ keep: "consumer-owned" })
  })
})

test("confirmed check-in remains claimed when local credential persistence fails", async () => {
  let posts = 0
  await withServer(request => {
    if (request.method === "GET") return json({ success: true,
      data: { enabled: true, stats: { checked_in_today: false } } })
    posts++
    return json({ success: true, message: "Check-in successful", data: { quota_awarded: 12500000 } })
  }, async base => {
    const auth = stored(base)
    const extension = await plugin.server({ client: { auth: {
      set: async () => { throw new Error("disk unavailable") },
    } } }, { baseURL: base })
    const result = await extension.auth.checkin(async () => auth)
    expect(result.outcome).toBe("claimed")
    expect(result.credit).toBe(25)
    expect(posts).toBe(1)
  })
})

test("check-in refuses a changed origin without forwarding stored credentials", async () => {
  let reached = false
  await withServer(() => { reached = true; return json({ success: true, data: user }) }, async base => {
    const store = { auth: stored("https://anyrouter.top") }
    const extension = await hooks(base, store)
    const original = structuredClone(store.auth)
    expect((await extension.auth.checkin(async () => store.auth)).outcome).toBe("failed")
    expect(reached).toBe(false)
    expect(store.auth).toEqual(original)
  })
})

test("Beijing consumption day rolls over at UTC 16:00, including year and leap-day boundaries", () => {
  const before = beijingDayRange(Date.parse("2026-11-08T15:59:59.999Z"))
  expect(before.startTimestamp).toBe(Date.parse("2026-11-07T16:00:00Z") / 1000)
  expect(before.endTimestamp).toBe(Date.parse("2026-11-08T15:59:59Z") / 1000)
  expect(before.date).toBe("2026-11-08")
  const midnight = beijingDayRange(Date.parse("2026-11-08T16:00:00Z"))
  expect(midnight.startTimestamp).toBe(midnight.endTimestamp)
  expect(midnight.date).toBe("2026-11-09")
  expect(beijingDayRange(Date.parse("2026-12-31T16:00:00Z")).date).toBe("2027-01-01")
  expect(beijingDayRange(Date.parse("2024-02-28T16:00:00Z")).date).toBe("2024-02-29")
})

test("first midday query includes all today's consumption but excludes gifts and other days", async () => {
  const now = Date.parse("2026-11-08T04:00:00Z")
  const midnight = Date.parse("2026-11-07T16:00:00Z") / 1000
  const end = now / 1000
  const logs = [
    { type: 2, created_at: midnight - 1, quota: 1000000 },
    { type: 2, created_at: midnight, quota: 100000 },
    { type: 2, created_at: end, quota: 200000 },
    { type: 2, created_at: end + 1, quota: 800000 },
    { type: 1, created_at: midnight + 1, quota: 12500000 },
    { type: 1, created_at: midnight + 2, quota: 500000 },
  ]
  const result = await queryUsage({ credential: credential(), userId: "42",
    fetcher: async (value, init) => {
      expect(init.method).toBe("GET")
      const url = new URL(value)
      if (url.pathname === "/api/user/self") return json({ success: true, data: user })
      const type = Number(url.searchParams.get("type"))
      const start = Number(url.searchParams.get("start_timestamp"))
      const finish = Number(url.searchParams.get("end_timestamp"))
      const quota = logs.filter(log => log.type === type && log.created_at >= start && log.created_at <= finish)
        .reduce((total, log) => total + log.quota, 0)
      return json({ success: true, data: { quota } })
    } }, () => now)
  expect(result.user.quota).toBe(12500000)
  expect(result.user.used_quota).toBe(2500000)
  expect(result.today.quota).toBe(300000)
  expect(result.today.date).toBe("2026-11-08")
})

test("a midnight crossed during user-info warmup selects the new consumption day", async () => {
  let now = Date.parse("2026-11-08T15:59:59Z")
  const newDay = Date.parse("2026-11-08T16:00:00Z") / 1000
  const result = await queryUsage({ credential: credential(), userId: "42",
    fetcher: async value => {
      const url = new URL(value)
      if (url.pathname === "/api/user/self") {
        now = newDay * 1000
        return json({ success: true, data: user })
      }
      const start = Number(url.searchParams.get("start_timestamp"))
      const end = Number(url.searchParams.get("end_timestamp"))
      return json({ success: true, data: { quota: start === newDay && end === newDay ? 1 : 999999 } })
    } }, () => now)
  expect(result.today.date).toBe("2026-11-09")
  expect(result.today.quota).toBe(1)
})

test("failed, missing or invalid daily statistics remain unknown, never fabricated zero", async () => {
  for (const stats of [{ success: false, data: { quota: 0 } }, { success: true, data: {} },
    { success: true, data: { quota: true } }, { success: true, data: { quota: "0" } },
    { success: true, data: { quota: Number.MAX_SAFE_INTEGER + 1 } }]) {
    const result = await queryUsage({ credential: credential(), userId: "42",
      fetcher: async value => json(new URL(value).pathname === "/api/user/self"
        ? { success: true, data: user } : stats) })
    expect(result.user.quota).toBe(12500000)
    expect(result.today.quota).toBeUndefined()
    expect(result.today.error).toBeDefined()
  }
  const zero = await queryUsage({ credential: credential(), userId: "42",
    fetcher: async value => json(new URL(value).pathname === "/api/user/self"
      ? { success: true, data: user } : { success: true, data: { quota: 0 } }) })
  expect(zero.today.quota).toBe(0)
  expect(zero.today.error).toBeUndefined()
})

test("balance card exposes a numeric wallet and separate daily and cumulative spend", async () => {
  await withServer(request => json(new URL(request.url).pathname === "/api/user/self"
    ? { success: true, data: user } : { success: true, data: { quota: 300000 } }), async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const result = await extension.auth.usage(async () => store.auth)
    expect(result.balance).toContain("$25.00")
    expect(result.balance).toBe("$25.00")
    expect(result.windows[1]).toEqual({ name: "余额", balance: 25, unit: "USD", display: "$25.00" })
    expect(result.windows[2].display).toContain("$0.60")
    expect(result.windows[2].aside).toBe(true)
    expect(result.balance).not.toContain("$5.00")
    expect(result.windows[0].display).toBe("$5.00")
    expect(result.signIn).toBe("kept")
  })
})

test("denied statistics preserve visible balance and login while actual 401 marks expiration", async () => {
  for (const [status, signIn] of [[403, "kept"], [401, "expired"]]) {
    await withServer(request => new URL(request.url).pathname === "/api/user/self"
      ? json({ success: true, data: user })
      : new Response(JSON.stringify({ success: false, message: "denied" }), { status }), async base => {
      const store = { auth: stored(base) }
      const extension = await hooks(base, store)
      const result = await extension.auth.usage(async () => store.auth)
      expect(result.balance).toContain("$25.00")
      expect(result.balance).not.toContain("$0.00")
      expect(result.balance).not.toContain("$5.00")
      expect(result.signIn).toBe(signIn)
    })
  }
})

const statWafHtml = "<!doctypehtml><html>WAF security level</html>"

function logPage(rows, page, total, pageSize = 100) {
  return json({ success: true, data: { items: rows, total, page, page_size: pageSize } })
}

test("path-specific WAF on stat auto-falls back to full consume-log pagination", async () => {
  const now = Date.parse("2026-11-08T04:00:00Z")
  const midnight = Date.parse("2026-11-07T16:00:00Z") / 1000
  const rows = Array.from({ length: 230 }, (_, index) => ({
    type: 2, created_at: midnight + index, quota: 1000,
  }))
  rows.push({ type: 1, created_at: midnight + 5, quota: 12500000 }) // recharge, not consume
  const seen = []
  const result = await queryUsage({ credential: credential(), userId: "42",
    fetcher: async value => {
      const url = new URL(value)
      seen.push(url.pathname + (url.searchParams.get("p") ? `?p=${url.searchParams.get("p")}` : ""))
      if (url.pathname === "/api/user/self") return json({ success: true, data: user })
      if (url.pathname === "/api/log/self/stat") {
        return new Response(statWafHtml, { status: 200,
          headers: { "Content-Type": "text/html", "X-Tengine-Error": "denied by http_security_level_rule" } })
      }
      if (url.pathname === "/api/log/self") {
        const page = Number(url.searchParams.get("p"))
        const start = (page - 1) * 100
        return logPage(rows.slice(start, start + 100), page, rows.length)
      }
      throw new Error("unexpected path")
    } }, () => now)
  expect(result.today.quota).toBe(230000)
  expect(result.today.source).toBe("logs")
  expect(result.today.error).toBeUndefined()
  expect(result.today.date).toBe("2026-11-08") // 12:00 Beijing on the same day
  expect(seen).toEqual(["/api/user/self", "/api/log/self/stat",
    "/api/log/self?p=1", "/api/log/self?p=2", "/api/log/self?p=3"])
  expect(seen.filter(s => s === "/api/log/self/stat")).toHaveLength(1)
})

test("fallback balance card marks log-sourced spend and keeps cumulative spend separate", async () => {
  await withServer(request => {
    const pathname = new URL(request.url).pathname
    if (pathname === "/api/user/self") return json({ success: true, data: user })
    if (pathname === "/api/log/self/stat") return new Response(statWafHtml, {
      headers: { "X-Tengine-Error": "denied by http_security_level_rule" } })
    return logPage([{ type: 2, quota: 300000 }], 1, 1)
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const result = await extension.auth.usage(async () => store.auth)
    expect(result.balance).toContain("$25.00")
    expect(result.windows[2].display).toContain("$0.60")
    expect(result.windows[2].display).toContain("消费日志汇总")
    expect(result.windows[2].display).not.toContain("不可用")
    expect(result.signIn).toBe("kept")
    expect(result.windows[0].display).toBe("$5.00")
  })
})

test("stat WAF is distinguishable from a genuine login expiration", async () => {
  await withServer(request => {
    const pathname = new URL(request.url).pathname
    if (pathname === "/api/user/self") return json({ success: true, data: user })
    if (pathname === "/api/log/self/stat") {
      return new Response(JSON.stringify({ success: false, message: "unauthorized" }), { status: 401 })
    }
    return logPage([], 1, 0)
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const result = await extension.auth.usage(async () => store.auth)
    expect(result.signIn).toBe("expired")
    expect(result.windows[2].display).toContain("不可用")
  })
})

test("incomplete, inconsistent or malformed log pages never fabricate a partial total", async () => {
  const badPages = [
    () => json({ success: false }),
    () => json({ success: true, data: { total: 1 } }),
    () => json({ success: true, data: { items: [{ type: 2, quota: "1" }], total: 1 } }),
    () => json({ success: true, data: { items: [{ type: 2, quota: 1, created_at: 1 }], total: 1 } }),
    () => json({ success: true, data: { items: [], total: 5 } }),
    () => json({ success: true, data: { items: Array(100).fill({ type: 2, quota: 1 }), total: 5000 } }),
  ]
  for (const badPage of badPages) {
    await withServer(request => {
      const pathname = new URL(request.url).pathname
      if (pathname === "/api/user/self") return json({ success: true, data: user })
      if (pathname === "/api/log/self/stat") return new Response(statWafHtml, {
        headers: { "X-Tengine-Error": "denied by http_security_level_rule" } })
      return badPage()
    }, async base => {
      const store = { auth: stored(base) }
      const extension = await hooks(base, store)
      const result = await extension.auth.usage(async () => store.auth)
      expect(result.balance).toContain("$25.00")
      expect(result.windows[2].display).toContain("不可用")
      expect(result.balance).not.toContain("$0.00")
      expect(result.signIn).toBe("kept")
    })
  }
})

test("zero-spend day from explicit empty log page is a real zero", async () => {
  await withServer(request => {
    const pathname = new URL(request.url).pathname
    if (pathname === "/api/user/self") return json({ success: true, data: user })
    if (pathname === "/api/log/self/stat") return new Response(statWafHtml, {
      headers: { "X-Tengine-Error": "denied by http_security_level_rule" } })
    return logPage([], 1, 0)
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const result = await extension.auth.usage(async () => store.auth)
    expect(result.windows[2].name).toBe("今日消耗")
    expect(result.windows[2].display).toContain("$0.00")
    expect(result.windows[2].display).not.toContain("不可用")
  })
})

test("daily fallback never issues a check-in POST", async () => {
  const methods = []
  await withServer(request => {
    methods.push(request.method)
    const pathname = new URL(request.url).pathname
    if (pathname === "/api/user/self") return json({ success: true, data: user })
    if (pathname === "/api/log/self/stat") return new Response(statWafHtml, {
      headers: { "X-Tengine-Error": "denied by http_security_level_rule" } })
    return logPage([{ type: 2, quota: 300000 }], 1, 1)
  }, async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    await extension.auth.usage(async () => store.auth)
    expect(methods.every(method => method === "GET")).toBe(true)
  })
})
test("expired legacy cookie credentials are rejected without contacting the server", async () => {
  let reached = false
  await expect(queryBalance({ credential: JSON.stringify({ cookies: [] }),
    fetcher: async () => { reached = true; return json({ success: true, data: user }) } }))
    .rejects.toMatchObject({ kind: "expired" })
  expect(reached).toBe(false)
})

test("PAT scope denial is distinct from token expiration and preserves the balance", async () => {
  await withServer(request => new URL(request.url).pathname === "/api/user/self"
    ? json({ success: true, data: user })
    : new Response(JSON.stringify({ success: false, code: "ACCESS_TOKEN_SCOPE_DENIED", message: "scope denied" }), { status: 403 }),
  async base => {
    const store = { auth: stored(base) }
    const extension = await hooks(base, store)
    const result = await extension.auth.usage(async () => store.auth)
    expect(result.balance).toBe("$25.00")
    expect(result.signIn).toBe("kept")
    expect(result.windows[2].display).toContain("权限")
  })
})
