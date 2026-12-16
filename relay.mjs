import { AnyRouterError, credentialAPIKeys, normalizeBaseURL, readCredential,
  resolveCredentialAPIKey, withAccountSession } from "./session.mjs"

const ENDPOINTS = [
  ["anthropic", "@ai-sdk/anthropic", "/v1"],
  ["openai-response", "@ai-sdk/openai", "/v1"],
  ["gemini", "@ai-sdk/google", "/v1beta"],
  ["openai", "@ai-sdk/openai-compatible", "/v1"],
]
const MODALITIES = ["text", "image", "audio", "video", "pdf"]
const PRIVATE_HEADERS = ["authorization", "proxy-authorization", "cookie", "set-cookie",
  "x-api-key", "x-goog-api-key", "x-auth-token", "new-api-user", "x-anyrouter-account-model",
  "host", "connection", "proxy-connection", "content-length", "forwarded"]
const PRIVATE_QUERY = new Set(["key", "apikey", "xapikey", "xgoogapikey", "accesstoken",
  "token", "authorization", "proxyauthorization", "auth", "cookie", "password", "username",
  "credential", "credentials", "clientsecret", "secret", "refreshtoken"])

/** @param {unknown} value 要验证的普通对象值。 */
function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

/** @param {unknown} id 服务端实际返回的模型标识；不允许空白或控制字符。 */
function safeModelID(id) {
  return typeof id === "string" && id.length > 0 && !/[\s\x00-\x1f\x7f]/u.test(id)
}

/** @param {object} options 会话参数，凭据必须包含模型 API Key。 */
export async function queryModels(options) {
  return withAccountSession({ ...options, authKind: "apiKey" }, async request => {
    const payload = await request("GET", "/v1/models")
    if (!object(payload) || !Array.isArray(payload.data)
        || payload.data.some(row => !object(row) || !safeModelID(row.id))) {
      throw new AnyRouterError("upstream", "模型列表格式无效，未生成替代模型")
    }
    return { models: payload.data }
  })
}

/**
 * @param {object[]} sources 按优先级排列的明确模型元数据，不按名称推测能力。
 * @param {(source: object) => unknown} read 要读取的元数据字段。
 * @param {(value: unknown) => boolean} valid 字段值的有效性判断。
 */
function first(sources, read, valid) {
  for (const source of sources) {
    const value = read(source)
    if (valid(value)) return value
  }
}

/** @param {object[]} sources 已配置模板与服务端明确元数据。 */
function modelMetadata(sources) {
  const integer = value => Number.isSafeInteger(value) && value >= 0
  const limit = {
    context: first(sources, source => source.limit?.context ?? source.context_length ?? source.context_window, integer) ?? 0,
    output: first(sources, source => source.limit?.output ?? source.max_output_tokens ?? source.outputTokenLimit, integer) ?? 0,
  }
  const input = first(sources, source => source.limit?.input ?? source.max_input_tokens ?? source.inputTokenLimit, integer)
  if (input !== undefined) limit.input = input
  const capabilities = { input: { text: true }, output: { text: true }, toolcall: true }
  for (const [key, alias] of [["reasoning", "reasoning"], ["toolcall", "tool_call"],
    ["temperature", "temperature"], ["attachment", "attachment"]]) {
    const value = first(sources, source => source.capabilities?.[key] ?? source[alias], value => typeof value === "boolean")
    if (value !== undefined) capabilities[key] = value
  }
  const interleaved = first(sources, source => source.capabilities?.interleaved ?? source.interleaved,
    value => typeof value === "boolean" || (object(value) && typeof value.field === "string"))
  if (interleaved !== undefined) capabilities.interleaved = interleaved
  for (const direction of ["input", "output"]) {
    for (const modality of MODALITIES) {
      const value = first(sources, source => {
        const explicit = source.capabilities?.[direction]?.[modality]
        if (typeof explicit === "boolean") return explicit
        const listed = source.modalities?.[direction]
        if (Array.isArray(listed)) return listed.includes(modality)
      }, value => typeof value === "boolean")
      if (value !== undefined) capabilities[direction][modality] = value
    }
  }
  const metadata = { limit, capabilities }
  if (capabilities.temperature !== undefined) metadata.temperature = capabilities.temperature
  for (const key of ["variants", "reasoning_options", "release_date", "status", "family", "tag", "serviceTiers", "free", "rate", "searchTool"]) {
    const value = first(sources, source => source[key], value => value !== undefined)
    if (value !== undefined) metadata[key] = value
  }
  // 价格只继承明确的模板或服务端声明，不用模型名称和倍率推算。
  const cost = first(sources, source => source.cost, object)
  if (cost !== undefined) metadata.cost = cost
  return metadata
}

/**
 * @param {object[]} rows /v1/models 返回的真实模型行。
 * @param {string} baseURL 已配置的 AnyRouter 服务根地址，可带部署路径。
 * @param {object} overrides 按模型键、id 或 api.id 精确对应的已配置描述符模板。
 */
export function modelCatalog(rows, baseURL, overrides = {}) {
  const base = normalizeBaseURL(baseURL)
  if (!Array.isArray(rows)) throw new AnyRouterError("upstream", "模型列表格式无效")
  const configured = Object.entries(object(overrides) ? overrides : {}).filter(([, template]) => object(template))
  const templates = new Map(configured)
  for (const [, template] of configured) {
    for (const id of [template.id, template.api?.id]) {
      if (safeModelID(id) && !templates.has(id)) templates.set(id, template)
    }
  }
  const catalog = Object.create(null)
  for (const row of rows) {
    if (!object(row) || !safeModelID(row.id)) throw new AnyRouterError("upstream", "模型标识格式无效")
    const declared = row.supported_endpoint_types
    if (declared != null && !Array.isArray(declared)) {
      throw new AnyRouterError("upstream", "模型接口类型格式无效")
    }
    const endpoint = !declared?.length ? ENDPOINTS[3] : ENDPOINTS.find(([type]) => declared.includes(type))
    if (!endpoint) continue
    const sources = [templates.get(row.id), row].filter(object)
    const name = first(sources, source => source.name, value => typeof value === "string" && value.trim().length > 0) ?? row.id
    catalog[row.id] = {
      id: row.id, name,
      api: { id: row.id, url: `${base}${endpoint[2]}`, npm: endpoint[1] },
      ...modelMetadata(sources),
    }
  }
  return catalog
}

/**
 * @param {object} options 会话参数，只查询当前模型 Key 的额度，不混用 PAT 账号余额。
 * 多 Key 账号取第一项；完整集合查询由插件逐项完成。
 */
export async function queryKeyUsage(options) {
  return withAccountSession({ ...options, authKind: "apiKey" }, async request => {
    const payload = await request("GET", "/api/usage/token/")
    const usage = payload?.data
    const quotaFields = ["total_granted", "total_used", "total_available"]
    if (!object(payload) || payload.code !== true || !object(usage)
        || typeof usage.name !== "string" || typeof usage.unlimited_quota !== "boolean"
        || !quotaFields.every(key => Number.isSafeInteger(usage[key]))
        || !Number.isSafeInteger(usage.expires_at) || usage.expires_at < 0
        || (usage.user_quota !== undefined && (!object(usage.user_quota)
          || !["total_available", "total_used"].every(key => Number.isSafeInteger(usage.user_quota[key]))))) {
      throw new AnyRouterError("upstream", "模型 Key 额度响应格式无效，未用账号余额或零值替代")
    }
    return { usage }
  })
}

/**
 * @param {Request | URL | string} input SDK 请求目标，只接受同源且位于服务部署路径下的模型接口。
 * @param {string} base 已规范化的服务根地址。
 */
function modelDestination(input, base) {
  let url
  try {
    const raw = input instanceof Request ? input.url : String(input)
    if (/[\x00-\x20\x7f\\#]/.test(raw)) throw new Error()
    url = new URL(raw)
  } catch { throw new AnyRouterError("config", "模型请求地址无效，未发送凭据") }
  if (url.origin !== new URL(base).origin || url.username || url.password || url.hash) {
    throw new AnyRouterError("config", "模型请求必须使用已保存的同源服务地址，且不能包含用户信息或片段")
  }
  const basePath = new URL(base).pathname.replace(/\/+$/, "")
  if (!url.pathname.startsWith(`${basePath}/`)) {
    throw new AnyRouterError("config", "已阻止服务部署路径之外的模型请求")
  }
  const path = url.pathname.slice(basePath.length)
  let protocol
  if (path === "/v1/chat/completions") protocol = "chat"
  else if (path === "/v1/responses" || path === "/v1/responses/compact") protocol = "responses"
  else if (path === "/v1/messages") protocol = "anthropic"
  else {
    const match = /^\/v1beta\/models\/([^/]+):(generateContent|streamGenerateContent|countTokens)$/.exec(path)
    if (match) {
      let id
      try { id = decodeURIComponent(match[1]) } catch {}
      if (safeModelID(id) && !/[\\/?#%]/.test(id) && id !== "." && id !== "..") protocol = "gemini"
    }
  }
  if (!protocol) throw new AnyRouterError("config", "已阻止未知或非文本模型接口，未发送凭据")
  for (const name of new Set(url.searchParams.keys())) {
    if (PRIVATE_QUERY.has(name.toLowerCase().replace(/[-_]/g, ""))) url.searchParams.delete(name)
  }
  let model
  if (protocol === "gemini") {
    const path = new URL(url.href).pathname.slice(new URL(base).pathname.replace(/\/+$/, "").length)
    const match = /^\/v1beta\/models\/([^/]+):(?:generateContent|streamGenerateContent|countTokens)$/.exec(path)
    try { model = decodeURIComponent(match[1]) } catch {}
  }
  return { url: url.href, protocol, model }
}

/** @param {unknown} body 模型请求正文；只从字符串 JSON 读取明确模型 ID。 */
function bodyModel(body) {
  if (typeof body !== "string") return ""
  try {
    const value = JSON.parse(body)
    return typeof value?.model === "string" ? value.model : ""
  } catch {
    return ""
  }
}

/** @param {AbortSignal | undefined} signal 调用方取消信号，取消原因不进入错误消息。 */
function checkCancelled(signal) {
  if (signal?.aborted) throw new AnyRouterError("cancelled", "模型请求已取消")
}

/**
 * @param {() => Promise<object>} getAuth 每次请求读取当前账号，不能缓存模型 Key。
 * @param {string} baseURL AnyRouter 服务根地址，必须与账号 metadata.origin 完全相同。
 * @param {object} options 可注入网络传输和仅用于 Responses 字符串正文的兼容转换。
 * @param {typeof fetch} options.fetcher 网络传输函数；默认使用宿主代理范围内的 fetch。
 * @param {(body: string) => string} options.responsesTransform 可选的 Responses 正文转换，不读取请求流。
 */
export function createModelFetch(getAuth, baseURL, { fetcher = globalThis.fetch, responsesTransform } = {}) {
  const base = normalizeBaseURL(baseURL)
  /** @param {Request | URL | string} input SDK 原始请求。 @param {RequestInit} init 原始正文、头部与取消信号。 */
  return async function modelFetch(input, init = {}) {
    const signal = init.signal ?? (input instanceof Request ? input.signal : undefined)
    checkCancelled(signal)
    const destination = modelDestination(input, base)
    let auth
    try { auth = await getAuth() }
    catch { checkCancelled(signal); throw new AnyRouterError("expired", "无法读取当前模型账号，请重新导入模型 API Key") }
    checkCancelled(signal)
    if (auth?.type !== "api") throw new AnyRouterError("expired", "当前账号没有模型 API Key，请重新导入")
    if (auth.metadata?.origin !== base) throw new AnyRouterError("config", "当前账号绑定的服务地址与模型请求不一致，未发送凭据")
    const entries = credentialAPIKeys(auth.key)
    if (entries.length === 0) throw new AnyRouterError("expired", "PAT 不能调用模型，请导入模型 API Key")
    const model = destination.model || bodyModel(init.body)
    const selected = model ? resolveCredentialAPIKey(auth.key, model) : entries.length === 1 ? entries[0] : undefined
    if (!selected) throw new AnyRouterError("config", "多 Key 账号的模型请求缺少有效的 model，未发送凭据")
    const apiKey = selected.apiKey
    const headers = new Headers(input instanceof Request ? input.headers : undefined)
    new Headers(init.headers).forEach((value, key) => headers.set(key, value))
    for (const name of PRIVATE_HEADERS) headers.delete(name)
    for (const name of [...headers.keys()]) if (name.startsWith("x-forwarded-")) headers.delete(name)
    headers.set("authorization", `Bearer ${apiKey}`)
    if (destination.protocol === "anthropic") {
      headers.set("x-api-key", apiKey)
      if (!headers.has("anthropic-version")) headers.set("anthropic-version", "2023-06-01")
    } else if (destination.protocol === "gemini") headers.set("x-goog-api-key", apiKey)
    let body = init.body
    if (destination.protocol === "responses" && typeof body === "string" && responsesTransform) {
      try { body = responsesTransform(body) }
      catch { checkCancelled(signal); throw new AnyRouterError("config", "Responses 正文兼容转换失败，未发送请求") }
    }
    let target = input
    // 仅 URL 清理时重建 Request；直接传递正文流，不 clone、读取或缓冲。
    if (input instanceof Request && destination.url !== input.url) {
      try { target = new Request(destination.url, input) }
      catch { checkCancelled(signal); throw new AnyRouterError("config", "模型请求正文状态无效，未发送请求") }
    } else if (!(input instanceof Request)) target = destination.url
    const prepared = { ...init, headers, signal, redirect: "manual", credentials: "omit" }
    if (body !== undefined) prepared.body = body
    checkCancelled(signal)
    try { return await fetcher(target, prepared) }
    catch (error) {
      const cancelled = signal?.aborted || error?.name === "AbortError"
      throw new AnyRouterError(cancelled ? "cancelled" : "network",
        cancelled ? "模型请求已取消" : "模型请求无法连接上游，请检查该账号的代理与网络；未自动重试")
    }
  }
}
