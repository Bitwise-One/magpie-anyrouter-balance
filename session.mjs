import { Cookie, CookieJar } from "tough-cookie"

export const DEFAULT_BASE_URL = "https://anyrouter.top"
export const DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
const WAF_COOKIE = "acw_sc__v2"
const XOR_KEY = Buffer.from("3000176000856006061501533003690027800375", "hex")
const UNSBOX = [15, 35, 29, 24, 33, 16, 1, 38, 10, 9, 19, 31, 40, 27, 22, 23,
  25, 13, 6, 11, 39, 18, 20, 8, 14, 21, 32, 26, 2, 30, 7, 4,
  17, 5, 3, 28, 34, 37, 12, 36]
const ARG1 = /\b(?:var|let|const)\s+arg1\s*=\s*(['"])([0-9a-fA-F]{40})\1/
const CHECKIN_CAPTCHA = /验证码|人机验证|captcha/i
const CHECKIN_ALREADY = /已(?:经)?签到|(?:今日|今天).*签过|already.*(?:signed|checked)/i
const CHECKIN_REWARD = /(?:获得|奖励|领取|received|awarded|earned)\s*[$＄]\s*(\d+(?:\.\d+)?)/i

export class AnyRouterError extends Error {
  constructor(kind, message, credential) {
    super(message)
    this.name = "AnyRouterError"
    this.kind = kind
    this.credential = credential
  }
}

export function normalizeBaseURL(value = DEFAULT_BASE_URL) {
  let url
  try { url = new URL(value) } catch { throw new AnyRouterError("config", "AnyRouter 服务地址无效") }
  const local = ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)
  if ((url.protocol !== "https:" && !(url.protocol === "http:" && local))
      || url.username || url.password || url.search || url.hash) {
    throw new AnyRouterError("config", "服务地址必须是 HTTPS，且不能包含凭据、查询或片段；仅本机测试允许 HTTP")
  }
  return url.href.replace(/\/+$/, "")
}

// Drop last-access timestamps: reading an unchanged cookie must not rewrite credentials.
function serializeJar(jar) {
  const state = jar.serializeSync()
  for (const cookie of state.cookies) delete cookie.lastAccessed
  return JSON.stringify(state)
}

export function importCookie(raw, baseURL = DEFAULT_BASE_URL) {
  const base = normalizeBaseURL(baseURL)
  if (typeof raw !== "string" || !raw.trim() || /[\r\n]/.test(raw)) {
    throw new AnyRouterError("config", "请粘贴单个账号的完整 Cookie 字符串")
  }
  const jar = new CookieJar()
  const url = `${base}/api/user/self`
  const secure = new URL(url).protocol === "https:"
  for (const part of raw.trim().replace(/^Cookie:\s*/i, "").split(";")) {
    if (!part.trim()) continue
    const cookie = Cookie.parse(part.trim())
    if (!cookie || !cookie.key || !part.includes("=")) {
      throw new AnyRouterError("config", "Cookie 格式无效，请使用 name=value; name=value")
    }
    cookie.path = "/"
    cookie.secure = secure
    try { jar.setCookieSync(cookie, url) }
    catch { throw new AnyRouterError("config", "Cookie 格式或作用域无效") }
  }
  if (!jar.getCookiesSync(url).some(cookie => cookie.key === "session" && cookie.value)) {
    throw new AnyRouterError("config", "完整 Cookie 必须包含有效的 session 登录凭据")
  }
  return serializeJar(jar)
}

function challengeCookie(arg) {
  const shuffled = Buffer.from(UNSBOX.map(index => arg[index - 1]).join(""), "hex")
  for (let index = 0; index < shuffled.length; index++) shuffled[index] ^= XOR_KEY[index]
  return shuffled.toString("hex")
}

function userData(data, userId) {
  if (!data || typeof data !== "object" || Array.isArray(data) || data.success !== true) {
    throw new AnyRouterError("upstream", "余额接口没有返回明确的成功状态")
  }
  const user = data.data
  if (!user || typeof user !== "object" || Array.isArray(user)
      || !Number.isSafeInteger(user.id) || user.id < 1) {
    throw new AnyRouterError("upstream", "余额响应缺少有效的用户 ID")
  }
  if (String(user.id) !== userId) {
    throw new AnyRouterError("config", "Cookie 与 New-Api-User 不属于同一个账号，请重新核对用户 ID")
  }
  if (!Number.isSafeInteger(user.quota) || !Number.isSafeInteger(user.used_quota)) {
    throw new AnyRouterError("upstream", "余额响应缺少有效的 quota/used_quota，不能显示估算值")
  }
  return user
}

async function withAccountSession({ credential, userId, baseURL = DEFAULT_BASE_URL,
  userAgent = DEFAULT_USER_AGENT, signal, fetcher = globalThis.fetch }, operation) {
  const base = normalizeBaseURL(baseURL)
  if (typeof userId !== "string" || !/^[1-9]\d*$/.test(userId)) {
    throw new AnyRouterError("config", "请输入浏览器 New-Api-User 请求头中的正整数用户 ID")
  }
  let jar
  try { jar = CookieJar.deserializeSync(JSON.parse(credential)) }
  catch { throw new AnyRouterError("config", "保存的 Cookie 状态损坏，请重新登录") }
  const abort = signal ? AbortSignal.any([signal, AbortSignal.timeout(30000)]) : AbortSignal.timeout(30000)

  async function request(method, path) {
    const url = `${base}${path}`
    const attempts = method === "GET" ? 3 : 1
    for (let attempt = 0; attempt < attempts; attempt++) {
      const headers = new Headers({ Accept: "application/json, text/plain, */*",
        "User-Agent": userAgent, Referer: `${base}/`, "New-Api-User": userId,
        Cookie: jar.getCookieStringSync(url) })
      let response
      try {
        // magpie supplies the current account's proxy to this fetch.
        response = await fetcher(url, { method, headers, redirect: "manual", signal: abort })
      } catch {
        throw new AnyRouterError(abort.aborted ? "cancelled" : "network",
          abort.aborted ? "请求已取消或超时" : "无法连接 AnyRouter，请检查该账号的代理与网络")
      }
      for (const value of response.headers.getSetCookie()) {
        jar.setCookieSync(value, url, { ignoreError: true })
      }
      const body = await response.text()
      const challenge = ARG1.exec(body)
      const denied = /denied/i.test(response.headers.get("X-Tengine-Error") ?? "")
      if (challenge || denied) {
        // A POST may already have been applied. Never solve-and-replay it.
        if (method !== "GET" || !challenge || attempt === attempts - 1) {
          throw new AnyRouterError("waf", method === "GET"
            ? "风控验证未通过：请在相同代理出口的浏览器完成验证，再更新 Cookie；交互验证码及未知挑战不能自动处理"
            : "签到 POST 被风控拦截：请求可能已被服务端执行，绝不自动重试；请在原站核对签到状态")
        }
        jar.setCookieSync(`${WAF_COOKIE}=${challengeCookie(challenge[2])}; Path=/${new URL(url).protocol === "https:" ? "; Secure" : ""}`, url)
        continue
      }
      let data
      try { data = JSON.parse(body) }
      catch { throw new AnyRouterError("waf", "接口返回非 JSON 页面，请检查浏览器验证状态；登录状态未被判定过期") }
      if (response.status === 401) {
        throw new AnyRouterError("expired", "登录已失效，请重新导入 Cookie")
      }
      if (response.status !== 200) {
        throw new AnyRouterError("upstream", `接口返回 HTTP ${response.status}，登录状态保持不变`)
      }
      return data
    }
  }

  try {
    return { ...await operation(request), credential: serializeJar(jar) }
  } catch (error) {
    if (error instanceof AnyRouterError) {
      error.credential = serializeJar(jar)
      throw error
    }
    throw new AnyRouterError("upstream", "读取接口响应失败，登录状态保持不变", serializeJar(jar))
  }
}

export async function queryBalance(options) {
  return withAccountSession(options, async request => ({
    user: userData(await request("GET", "/api/user/self"), options.userId),
  }))
}

export function beijingDayRange(now = Date.now()) {
  const endTimestamp = Math.floor(now / 1000)
  const offset = 8 * 60 * 60
  const startTimestamp = Math.floor((endTimestamp + offset) / 86400) * 86400 - offset
  const date = new Date((startTimestamp + offset) * 1000).toISOString().slice(0, 10)
  return { startTimestamp, endTimestamp, date }
}

function dailyQuota(data) {
  if (!data || typeof data !== "object" || Array.isArray(data) || data.success !== true) {
    throw new AnyRouterError("upstream", "今日消费统计没有返回明确的成功状态")
  }
  if (!data.data || typeof data.data !== "object" || Array.isArray(data.data)
      || !Number.isSafeInteger(data.data.quota)) {
    throw new AnyRouterError("upstream", "今日消费统计缺少有效的 quota，不能显示估算值")
  }
  return data.data.quota
}

const LOG_PAGE_SIZE = 100
const MAX_LOG_PAGES = 20

async function sumTodayFromLogs(request, range) {
  let total = 0n
  let seen = 0
  let expected = null
  for (let page = 1; page <= MAX_LOG_PAGES; page++) {
    const data = await request("GET",
      `/api/log/self?p=${page}&page_size=${LOG_PAGE_SIZE}&type=2&start_timestamp=${range.startTimestamp}&end_timestamp=${range.endTimestamp}`)
    if (!data || typeof data !== "object" || Array.isArray(data) || data.success !== true
        || !data.data || typeof data.data !== "object" || Array.isArray(data.data)
        || !Array.isArray(data.data.items) || !Number.isSafeInteger(data.data.total)
        || data.data.total < 0) {
      throw new AnyRouterError("upstream", "消费日志分页格式无效，无法汇总今日消耗")
    }
    if (expected === null) expected = data.data.total
    else if (data.data.total !== expected) {
      throw new AnyRouterError("upstream", "消费日志分页总数变化，无法汇总今日消耗")
    }
    const items = data.data.items
    if (items.length === 0 && seen < expected) {
      throw new AnyRouterError("upstream", "消费日志分页提前结束，无法汇总今日消耗")
    }
    for (const item of items) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw new AnyRouterError("upstream", "消费日志条目格式无效，无法汇总今日消耗")
      }
      // The stat endpoint is filtered server-side; validate again before summing.
      if (item.type !== undefined && item.type !== 2) continue
      if (!Number.isSafeInteger(item.quota)) {
        throw new AnyRouterError("upstream", "消费日志条目缺少有效 quota，无法汇总今日消耗")
      }
      if (item.created_at !== undefined
          && (!Number.isSafeInteger(item.created_at)
              || item.created_at < range.startTimestamp || item.created_at > range.endTimestamp)) {
        throw new AnyRouterError("upstream", "消费日志时间超出今日范围，无法汇总今日消耗")
      }
      total += BigInt(item.quota)
    }
    seen += items.length
    if (seen >= expected) break
    if (page === MAX_LOG_PAGES) {
      throw new AnyRouterError("upstream", `今日消费日志超过 ${MAX_LOG_PAGES * LOG_PAGE_SIZE} 条，无法完整汇总`)
    }
  }
  if (seen !== expected || total > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new AnyRouterError("upstream", "今日消费日志未完整汇总，不显示估算值")
  }
  return Number(total)
}

export async function queryUsage(options, clock = Date.now) {
  return withAccountSession(options, async request => {
    const user = userData(await request("GET", "/api/user/self"), options.userId)
    // Capture the date after user-info warmup: a slow request can cross Beijing midnight.
    const range = beijingDayRange(clock())
    try {
      const stats = await request("GET", `/api/log/self/stat?type=2&start_timestamp=${range.startTimestamp}&end_timestamp=${range.endTimestamp}`)
      return { user, today: { ...range, quota: dailyQuota(stats) } }
    } catch (error) {
      if (!(error instanceof AnyRouterError)) throw error
      if (error.kind === "cancelled" || error.kind === "expired") {
        return { user, today: { ...range, error: error.message, kind: error.kind } }
      }
      // /api/log/self/stat can be blocked by a path-specific WAF rule while the
      // paginated consume logs remain reachable. Sum those logs instead.
      try {
        return { user, today: { ...range, quota: await sumTodayFromLogs(request, range), source: "logs" } }
      } catch (fallbackError) {
        const reason = fallbackError instanceof AnyRouterError
          ? fallbackError.message : "消费日志汇总失败"
        const kind = fallbackError instanceof AnyRouterError && fallbackError.kind === "expired"
          ? "expired" : "kept"
        return { user, today: { ...range,
          error: `${reason}（仅影响今日消耗；余额与签到不受影响，可稍后重试）`, kind } }
      }
    }
  })
}

function checkinResult(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)
      || typeof data.success !== "boolean") {
    throw new AnyRouterError("upstream", "签到接口没有返回有效的成功状态")
  }
  const message = typeof data.message === "string" ? data.message.trim() : ""
  if (CHECKIN_CAPTCHA.test(message)) return { outcome: "captcha", message }
  if (CHECKIN_ALREADY.test(message)) {
    return { outcome: "done", message }
  }
  if (!data.success) return { outcome: "failed", message: message || "签到失败" }
  // AnyRouter's empty success message means there was nothing left to claim today.
  if (!message) return { outcome: "done", message: "今日已签到" }
  const reward = CHECKIN_REWARD.exec(message)
  const credit = reward ? Number(reward[1]) : NaN
  return { outcome: "claimed", message,
    ...(Number.isFinite(credit) && credit > 0 ? { credit } : {}) }
}

export async function checkIn(options) {
  return withAccountSession(options, async request => {
    // Read-only warmup verifies account identity and acquires WAF cookies before mutation.
    const warmup = await request("GET", "/api/user/self")
    if (typeof warmup?.message === "string" && CHECKIN_CAPTCHA.test(warmup.message)) {
      throw new AnyRouterError("waf", "签到前需要浏览器验证码，请在原站完成验证")
    }
    userData(warmup, options.userId)
    return { result: checkinResult(await request("POST", "/api/user/sign_in")) }
  })
}

export function formatUSD(quota) {
  const amount = BigInt(quota)
  const negative = amount < 0n
  const absolute = negative ? -amount : amount
  const whole = absolute / 500000n
  const fraction = ((absolute % 500000n) * 2n).toString().padStart(6, "0")
  const decimals = fraction.replace(/0+$/, "").padEnd(2, "0")
  return `${negative ? "-" : ""}$${whole}.${decimals}`
}
