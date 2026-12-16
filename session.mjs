import { CookieJar } from "tough-cookie"

export const DEFAULT_BASE_URL = "https://anyrouter.top"
export const DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
const WAF_COOKIE = "acw_sc__v2"
const XOR_KEY = Buffer.from("3000176000856006061501533003690027800375", "hex")
const UNSBOX = [15, 35, 29, 24, 33, 16, 1, 38, 10, 9, 19, 31, 40, 27, 22, 23,
  25, 13, 6, 11, 39, 18, 20, 8, 14, 21, 32, 26, 2, 30, 7, 4,
  17, 5, 3, 28, 34, 37, 12, 36]
const ARG1 = /\b(?:var|let|const)\s+arg1\s*=\s*(['"])([0-9a-fA-F]{40})\1/
const CHECKIN_CAPTCHA = /验证码|人机验证|captcha|turnstile/i
const CHECKIN_ALREADY = /已(?:经)?签到|(?:今日|今天).*签过|already.*(?:signed|checked)/i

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

function usableAPIKey(value) {
  return typeof value === "string" && !value.startsWith("nap_") && /^[A-Za-z0-9_-]{20,512}$/.test(value)
}

/** @param {string} apiKey 模型 Key；返回不可逆摘要，用作账号身份和模型路由标识。 */
export function apiKeyFingerprint(apiKey) {
  const hasher = new Bun.CryptoHasher("sha256")
  hasher.update(apiKey)
  return Array.from(hasher.digest(), byte => byte.toString(16).padStart(2, "0")).join("")
}

/** @param {object} entry 模型 Key 条目；返回可写入版本化凭据的安全副本。 */
function normalizeAPIKeyEntry(entry) {
  const value = typeof entry === "string" ? { apiKey: entry } : entry
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new AnyRouterError("config", "模型 API Key 条目格式无效")
  }
  const apiKey = typeof value.apiKey === "string" ? value.apiKey.trim().replace(/^Bearer +/i, "") : ""
  if (!usableAPIKey(apiKey)) {
    throw new AnyRouterError("config", "请输入完整的模型 API Key，不能使用 nap_ 安全访问令牌替代")
  }
  if (value.id !== undefined && (!Number.isSafeInteger(value.id) || value.id < 1)) {
    throw new AnyRouterError("config", "模型 API Key ID 无效")
  }
  const name = typeof value.name === "string" ? value.name.trim() : ""
  return {
    ...(value.id !== undefined ? { id: value.id } : {}),
    ...(name ? { name } : {}),
    apiKey,
  }
}

/** @param {object[]} entries 模型 Key 条目；去重并保留第一项的名称与 ID。 */
function normalizeAPIKeyEntries(entries = []) {
  if (!Array.isArray(entries)) throw new AnyRouterError("config", "模型 API Key 列表格式无效")
  const seen = new Set()
  const out = []
  for (const value of entries) {
    const entry = normalizeAPIKeyEntry(value)
    if (seen.has(entry.apiKey)) continue
    seen.add(entry.apiKey)
    out.push(entry)
  }
  return out
}

/** @param {unknown} routes 模型到 Key 的路由表；只接受字符串选择器。 */
function normalizeModelRoutes(routes) {
  if (routes === undefined) return undefined
  if (!routes || typeof routes !== "object" || Array.isArray(routes)) {
    throw new AnyRouterError("config", "模型 API Key 路由格式无效")
  }
  const out = {}
  for (const [model, selector] of Object.entries(routes)) {
    if (!model || typeof selector !== "string" || !/^(?:id:[1-9]\d*|key:[0-9a-f]{64})$/.test(selector)) {
      throw new AnyRouterError("config", "模型 API Key 路由格式无效")
    }
    out[model] = selector
  }
  return out
}

function serializeCredential(accessToken, jar, apiKeys = [], modelRoutes) {
  const wafCookies = jar.serializeSync()
  for (const cookie of wafCookies.cookies) delete cookie.lastAccessed
  const keys = normalizeAPIKeyEntries(apiKeys)
  const routes = normalizeModelRoutes(modelRoutes)
  return JSON.stringify({
    version: 2,
    accessToken,
    ...(keys.length ? {
      apiKey: keys[0].apiKey,
      ...(keys.length > 1 ? { apiKeys: keys } : {}),
    } : {}),
    ...(routes && Object.keys(routes).length ? { modelRoutes: routes } : {}),
    wafCookies,
  })
}

export function importAccessToken(raw) {
  if (typeof raw !== "string" || !/^nap_[A-Za-z0-9]{43}$/.test(raw.trim())) {
    throw new AnyRouterError("config", "请输入完整的 New API 安全访问令牌（nap_ 开头）")
  }
  return serializeCredential(raw.trim(), new CookieJar())
}

/** @param {string} raw 模型 API Key；@param {string} accessToken 可选的账号监控 PAT。 */
export function importAPIKey(raw, accessToken = "") {
  return importAPIKeys([{ apiKey: raw }], accessToken)
}

/** @param {object[]} entries 模型 Key 条目；@param {string} accessToken 可选账号监控 PAT。 */
export function importAPIKeys(entries, accessToken = "") {
  const keys = normalizeAPIKeyEntries(entries)
  if (keys.length === 0) throw new AnyRouterError("config", "请至少输入一个模型 API Key")
  const pat = typeof accessToken === "string" ? accessToken.trim() : ""
  if (pat && !/^nap_[A-Za-z0-9]{43}$/.test(pat)) {
    throw new AnyRouterError("config", "可选监控令牌必须是完整的 nap_ 安全访问令牌")
  }
  return serializeCredential(pat || undefined, new CookieJar(), keys)
}

/** @param {string} raw 每行一个模型 API Key；@param {string} accessToken 可选账号监控 PAT。 */
export function importAPIKeysFromText(raw, accessToken = "") {
  if (typeof raw !== "string") throw new AnyRouterError("config", "请输入模型 API Key")
  const keys = raw.split(/\r?\n/).map(value => value.trim()).filter(Boolean)
  return importAPIKeys(keys.map(apiKey => ({ apiKey })), accessToken)
}

/** @param {string} credential 宿主保存的版本化凭据；不把两类密钥互相替代。 */
export function readCredential(credential) {
  let saved
  try { saved = JSON.parse(credential) }
  catch { throw new AnyRouterError("expired", "旧版浏览器 Cookie 登录已不兼容，请重新导入凭据") }
  if (!saved || saved.version !== 2 || !saved.wafCookies
      || (!saved.accessToken && !saved.apiKey && !saved.apiKeys)) {
    throw new AnyRouterError("expired", "旧版浏览器 Cookie 登录已不兼容，请重新导入凭据")
  }
  if (saved.accessToken !== undefined && !/^nap_[A-Za-z0-9]{43}$/.test(saved.accessToken)) {
    throw new AnyRouterError("config", "保存的安全访问令牌格式无效，请重新导入")
  }
  if (saved.apiKey !== undefined && !usableAPIKey(saved.apiKey)) {
    throw new AnyRouterError("config", "保存的模型 API Key 格式无效，请重新导入")
  }
  if (saved.apiKeys !== undefined) normalizeAPIKeyEntries(saved.apiKeys)
  if (saved.modelRoutes !== undefined) normalizeModelRoutes(saved.modelRoutes)
  return saved
}

/** @param {string} credential 宿主保存的版本化凭据；按保存顺序返回全部模型 Key。 */
export function credentialAPIKeys(credential) {
  const saved = readCredential(credential)
  const entries = saved.apiKeys ? normalizeAPIKeyEntries(saved.apiKeys) : []
  if (saved.apiKey && !entries.some(entry => entry.apiKey === saved.apiKey)) {
    entries.push({ apiKey: saved.apiKey })
  }
  return entries
}

/** @param {object} entry 模型 Key 条目；返回写入模型路由的稳定选择器。 */
export function apiKeyRef(entry) {
  const key = normalizeAPIKeyEntry(entry)
  return key.id !== undefined ? `id:${key.id}` : `key:${apiKeyFingerprint(key.apiKey)}`
}

/**
 * @param {string} credential 当前版本化凭据。
 * @param {object} changes 要替换的模型 Key 集合或模型路由；未提供项保持原值。
 */
export function updateCredential(credential, { apiKeys, modelRoutes } = {}) {
  const saved = readCredential(credential)
  let jar
  try { jar = CookieJar.deserializeSync(saved.wafCookies) }
  catch { throw new AnyRouterError("config", "保存的风控 Cookie 状态损坏，请重新导入安全访问令牌") }
  return serializeCredential(saved.accessToken, jar,
    apiKeys === undefined ? credentialAPIKeys(credential) : apiKeys,
    modelRoutes === undefined ? saved.modelRoutes : modelRoutes)
}

/** @param {string} credential 当前凭据；@param {string} model 要调用的模型 ID。 */
export function resolveCredentialAPIKey(credential, model) {
  const saved = readCredential(credential)
  const entries = credentialAPIKeys(credential)
  const selector = saved.modelRoutes?.[model]
  const selected = selector ? entries.find(entry => apiKeyRef(entry) === selector) : undefined
  if (selected) return selected
  if (entries.length === 1) return entries[0]
  if (entries.length === 0) throw new AnyRouterError("config", "该账号尚未导入模型 API Key")
  throw new AnyRouterError("config", `模型「${model}」尚未绑定模型 API Key，请刷新模型列表`)
}

/**
 * @param {string} current 当前已保存的版本化凭据。
 * @param {string} incoming 即将写回的版本化凭据；风控 Cookie 以它为准。
 * 合并两类密钥，避免旧调用返回的仅 PAT 快照删除当前账号已有的模型 Key。
 */
export function mergeCredential(current, incoming) {
  const saved = readCredential(current)
  const next = readCredential(incoming)
  const keys = normalizeAPIKeyEntries([...credentialAPIKeys(incoming), ...credentialAPIKeys(current)])
  let jar
  try { jar = CookieJar.deserializeSync(next.wafCookies) }
  catch { throw new AnyRouterError("config", "保存的风控 Cookie 状态损坏，请重新导入安全访问令牌") }
  return serializeCredential(next.accessToken ?? saved.accessToken, jar, keys,
    { ...saved.modelRoutes, ...next.modelRoutes })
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
  if (userId !== undefined && String(user.id) !== userId) {
    throw new AnyRouterError("config", "安全访问令牌与保存的用户 ID 不匹配，请重新导入令牌")
  }
  if (!Number.isSafeInteger(user.quota) || !Number.isSafeInteger(user.used_quota)) {
    throw new AnyRouterError("upstream", "余额响应缺少有效的 quota/used_quota，不能显示估算值")
  }
  return user
}

/** @param {object} options 账号凭据、代理请求与认证类型；@param {Function} operation 有界接口操作。 */
export async function withAccountSession({ credential, userId, baseURL = DEFAULT_BASE_URL,
  userAgent = DEFAULT_USER_AGENT, signal, fetcher = globalThis.fetch, authKind = "pat",
  apiKeyEntry }, operation) {
  const base = normalizeBaseURL(baseURL)
  const saved = readCredential(credential)
  const selected = authKind === "apiKey" && apiKeyEntry ? normalizeAPIKeyEntry(apiKeyEntry) : undefined
  const secret = authKind === "apiKey" ? selected?.apiKey ?? saved.apiKey : saved.accessToken
  if (!secret) {
    throw new AnyRouterError("config", authKind === "apiKey"
      ? "该账号尚未导入模型 API Key" : "账号监控和签到需要另行导入 nap_ 安全访问令牌（PAT）")
  }
  if (userId !== undefined && (typeof userId !== "string" || !/^[1-9]\d*$/.test(userId))) {
    throw new AnyRouterError("config", "保存的 Any Router 用户 ID 无效，请重新导入令牌")
  }
  let jar
  try { jar = CookieJar.deserializeSync(saved.wafCookies) }
  catch { throw new AnyRouterError("config", "保存的风控 Cookie 状态损坏，请重新导入安全访问令牌") }
  const abort = signal ? AbortSignal.any([signal, AbortSignal.timeout(30000)]) : AbortSignal.timeout(30000)

  async function request(method, path) {
    const url = `${base}${path}`
    const attempts = method === "GET" ? 3 : 1
    for (let attempt = 0; attempt < attempts; attempt++) {
      const headers = new Headers({ Accept: "application/json, text/plain, */*",
        "User-Agent": userAgent, Referer: `${base}/`, Authorization: `Bearer ${secret}`,
        Cookie: jar.getCookieStringSync(url) })
      let response
      try {
        response = await fetcher(url, { method, headers, redirect: "manual", signal: abort })
      } catch {
        throw new AnyRouterError(abort.aborted ? "cancelled" : "network",
          abort.aborted ? "请求已取消或超时" : "无法连接 Any Router，请检查该账号的代理与网络")
      }
      for (const value of response.headers.getSetCookie()) {
        jar.setCookieSync(value, url, { ignoreError: true })
      }
      const body = await response.text()
      const challenge = ARG1.exec(body)
      const denied = /denied/i.test(response.headers.get("X-Tengine-Error") ?? "")
      if (challenge || denied) {
        if (method !== "GET" || !challenge || attempt === attempts - 1) {
          throw new AnyRouterError("waf", method === "GET"
            ? "风控验证未通过：请在相同代理出口的浏览器完成验证；交互验证码及未知挑战不能自动处理"
            : "签到 POST 被风控拦截：请求可能已被服务端执行，绝不自动重试；请在原站核对签到状态")
        }
        jar.setCookieSync(`${WAF_COOKIE}=${challengeCookie(challenge[2])}; Path=/${new URL(url).protocol === "https:" ? "; Secure" : ""}`, url)
        continue
      }
      let data
      try { data = JSON.parse(body) }
      catch { throw new AnyRouterError("waf", "接口返回非 JSON 页面，请检查浏览器验证状态；认证状态未被判定过期") }
      if (response.status === 401) {
        throw new AnyRouterError("expired", authKind === "apiKey"
          ? "模型 API Key 已失效或被撤销，请重新导入"
          : "安全访问令牌已失效或被撤销，请重新创建并导入令牌")
      }
      if (response.status === 403 && data?.code === "ACCESS_TOKEN_SCOPE_DENIED") {
        throw new AnyRouterError("scope", "安全访问令牌缺少此接口所需的权限，请重新签发包含对应权限的令牌")
      }
      if (response.status !== 200) {
        throw new AnyRouterError("upstream", `接口返回 HTTP ${response.status}，认证状态保持不变`)
      }
      return data
    }
  }

  try {
    return { ...await operation(request),
      credential: serializeCredential(saved.accessToken, jar, credentialAPIKeys(credential), saved.modelRoutes) }
  } catch (error) {
    if (error instanceof AnyRouterError) {
      error.credential = serializeCredential(saved.accessToken, jar, credentialAPIKeys(credential), saved.modelRoutes)
      throw error
    }
    throw new AnyRouterError("upstream", "读取接口响应失败，认证状态保持不变",
      serializeCredential(saved.accessToken, jar, credentialAPIKeys(credential), saved.modelRoutes))
  }
}

export async function queryBalance(options) {
  return withAccountSession(options, async request => ({
    user: userData(await request("GET", "/api/user/self"), options.userId),
  }))
}

/** @param {object} item 模型 Key 列表项；返回可安全展示的字段，缺失字段保持未知。 */
function modelKeyItem(item) {
  if (!item || typeof item !== "object" || Array.isArray(item)
      || !Number.isSafeInteger(item.id) || item.id < 1) {
    throw new AnyRouterError("upstream", "模型 Key 列表缺少有效 ID，不能自动选择")
  }
  const name = typeof item.name === "string" ? item.name.trim() : ""
  const expired = Number.isSafeInteger(item.expired_time) ? item.expired_time : undefined
  const remain = Number.isSafeInteger(item.remain_quota) ? item.remain_quota : undefined
  const usable = item.status === 1
    && (expired === -1 || (expired !== undefined && expired > Math.floor(Date.now() / 1000)))
    && (item.unlimited_quota === true || (remain !== undefined && remain > 0))
  return { id: item.id, name, usable }
}

/** @param {object} options 账号监控凭据参数，列出模型 Key 需要 api_key:read scope。 */
export async function queryModelKeys(options) {
  return withAccountSession(options, async request => {
    const pageSize = 100
    const keys = []
    let expected
    for (let pageNumber = 1; ; pageNumber++) {
      const page = await request("GET", `/api/token/?p=${pageNumber}&page_size=${pageSize}`)
      if (!page || typeof page !== "object" || Array.isArray(page) || page.success !== true
          || !page.data || typeof page.data !== "object" || Array.isArray(page.data)
          || !Array.isArray(page.data.items)) {
        throw new AnyRouterError("upstream", "模型 Key 列表格式无效，不能自动选择")
      }
      if (page.data.total !== undefined) {
        if (!Number.isSafeInteger(page.data.total) || page.data.total < 0
            || (expected !== undefined && page.data.total !== expected)) {
          throw new AnyRouterError("upstream", "模型 Key 列表总数无效或分页期间发生变化")
        }
        expected ??= page.data.total
      }
      keys.push(...page.data.items.map(modelKeyItem))
      if (page.data.items.length === 0) {
        if (expected !== undefined && keys.length < expected) {
          throw new AnyRouterError("upstream", "模型 Key 列表分页提前结束")
        }
        break
      }
      if (expected !== undefined && keys.length >= expected) {
        if (keys.length !== expected) {
          throw new AnyRouterError("upstream", "模型 Key 列表分页数量不一致")
        }
        break
      }
      if (expected === undefined && page.data.items.length < pageSize) break
      if (pageNumber >= 100) {
        throw new AnyRouterError("upstream", "模型 Key 数量超过安全上限，不能自动全部导入")
      }
    }
    return { keys }
  })
}

/** @param {object} options 账号监控凭据参数；@param {number} id 要读取的模型 Key ID。 */
export async function revealModelKey(options, id) {
  if (!Number.isSafeInteger(id) || id < 1) throw new AnyRouterError("config", "模型 Key ID 无效")
  return withAccountSession(options, async request => {
    const data = await request("POST", `/api/token/${id}/key`)
    const apiKey = data?.data?.key
    if (data?.success !== true || typeof apiKey !== "string" || !apiKey.trim()) {
      throw new AnyRouterError("upstream", "服务端没有返回可用的模型 Key；请在官网确认该 Key 状态")
    }
    return { apiKey: apiKey.trim() }
  })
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
      if (error.kind === "cancelled" || error.kind === "expired" || error.kind === "scope") {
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

function apiMessage(data) {
  return typeof data?.message_key === "string" ? data.message_key
    : typeof data?.message === "string" ? data.message : ""
}

function checkinResult(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)
      || typeof data.success !== "boolean") {
    throw new AnyRouterError("upstream", "签到接口没有返回有效的成功状态")
  }
  const message = apiMessage(data)
  if (CHECKIN_CAPTCHA.test(message)) return { outcome: "captcha", message }
  if (CHECKIN_ALREADY.test(message)) return { outcome: "done", message }
  if (!data.success) return { outcome: "failed", message: data.message || message || "签到失败" }
  const quota = data.data?.quota_awarded
  if (!Number.isSafeInteger(quota) || quota < 0) {
    throw new AnyRouterError("upstream", "签到成功响应缺少有效的 quota_awarded；请在官网确认签到状态")
  }
  return { outcome: "claimed", message: data.message || "签到成功",
    ...(quota > 0 ? { credit: quota / 500000 } : {}) }
}

export async function checkIn(options) {
  return withAccountSession(options, async request => {
    const status = await request("GET", "/api/user/checkin")
    const checkin = status?.data
    if (status?.success !== true || !checkin || typeof checkin !== "object" || Array.isArray(checkin)) {
      const message = apiMessage(status)
      if (/not enabled|未启用/i.test(message)) {
        return { result: { outcome: "failed", message: "Any Router 当前未启用签到" } }
      }
      if (CHECKIN_CAPTCHA.test(message)) {
        return { result: { outcome: "captcha", message: message || "请在原站完成 Turnstile 验证" } }
      }
      throw new AnyRouterError("upstream", "无法确认 Any Router 签到状态；未发送签到请求")
    }
    if (checkin.enabled !== true) {
      return { result: { outcome: "failed", message: "Any Router 当前未启用签到" } }
    }
    if (checkin.stats?.checked_in_today === true) {
      return { result: { outcome: "done", message: "今日已签到" } }
    }
    if (!checkin.stats || typeof checkin.stats !== "object" || Array.isArray(checkin.stats)
        || typeof checkin.stats.checked_in_today !== "boolean") {
      throw new AnyRouterError("upstream", "签到状态未明确说明今日是否已签到；未发送签到请求")
    }
    return { result: checkinResult(await request("POST", "/api/user/checkin")) }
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
