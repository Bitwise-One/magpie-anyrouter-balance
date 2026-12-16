import { AnyRouterError, DEFAULT_BASE_URL, DEFAULT_USER_AGENT, checkIn, formatUSD,
  importAPIKey, importAccessToken, mergeCredential, normalizeBaseURL, queryBalance, queryModelKeys,
  queryUsage, readCredential, revealModelKey } from "./session.mjs"
import { createModelFetch, modelCatalog, queryKeyUsage, queryModels } from "./relay.mjs"
import { prepareResponsesBody } from "./responses-compat.mjs"

const PROVIDER = "anyrouter-balance"

async function AnyRouterBalancePlugin({ client, magpie }, options = {}) {
  const inflight = new Map()
  const modelHealth = new Map()
  const configuredBase = () => normalizeBaseURL(options.baseURL ?? DEFAULT_BASE_URL)

  function requestOptions(auth, signal) {
    const baseURL = configuredBase()
    if (auth?.type !== "api" || auth.metadata?.origin !== baseURL) {
      throw new AnyRouterError("config", "服务地址与登录时不同；为防止凭据外发，请在新地址重新导入凭据")
    }
    return { credential: auth.key, userId: auth.metadata?.userId, baseURL,
      userAgent: auth.metadata?.userAgent ?? options.userAgent ?? DEFAULT_USER_AGENT, signal }
  }

  async function persist(snapshot, credential, getAuth) {
    const current = await getAuth()
    // A finished old request must not replace a newly imported login or revive a logout.
    if (!current || current.key !== snapshot.key) return false
    const merged = mergeCredential(current.key, credential)
    const accountId = current.metadata?.email ?? `AnyRouter #${current.metadata?.userId}`
    const uid = current.metadata?.apiKeyId ?? current.metadata?.userId
    if (merged === current.key && current.accountId === accountId && current.uid === uid) return true
    await client.auth.set({ path: { id: PROVIDER }, body: {
      ...current, key: merged, accountId, uid,
    } })
    return true
  }

  async function readUsage(auth, getAuth, signal) {
    try {
      const saved = readCredential(auth.key)
      if (saved.apiKey) return await readAPIUsage(auth, saved, getAuth, signal)
      const result = await queryUsage(requestOptions(auth, signal))
      if (!await persist(auth, result.credential, getAuth)) {
        return { error: "登录信息在查询期间已更新，请重新查询", signIn: "kept", windows: [] }
      }
      return decorate({ user: result.user.username || `AnyRouter #${result.user.id}`,
        balance: formatUSD(result.user.quota), signIn: result.today.kind === "expired" ? "expired" : "kept",
        windows: monitoringWindows(result.user, result.today) }, saved, auth, result.user.quota)
    } catch (error) {
      if (error instanceof AnyRouterError && error.credential && !await persist(auth, error.credential, getAuth)) {
        return { error: "登录信息在查询期间已更新，请重新查询", signIn: "kept", windows: [] }
      }
      return { error: safeMessage(error, "读取或保存账号状态失败，请检查本地凭据存储"),
        signIn: error instanceof AnyRouterError && error.kind === "expired" ? "expired" : "kept", windows: [] }
    }
  }

  async function runCheckin(auth, getAuth, signal) {
    let completed
    try {
      const result = await checkIn(requestOptions(auth, signal))
      completed = result.result
      if (!await persist(auth, result.credential, getAuth)) {
        return { ...completed, message: `${completed.message ?? ""}；登录信息已更新，旧安全访问令牌未保存` }
      }
      return completed
    } catch (error) {
      // A successful POST stays successful even if local credential persistence fails.
      if (completed) return { ...completed, message: `${completed.message ?? ""}；本地凭据保存失败` }
      if (error instanceof AnyRouterError) {
        if (error.credential) {
          try {
            if (!await persist(auth, error.credential, getAuth)) {
              return { outcome: "failed", message: "登录信息已更新，未覆盖新安全访问令牌；请重新检查签到状态" }
            }
          } catch {
            return { outcome: error.kind === "waf" ? "captcha" : "failed",
              message: `${error.message}；本地凭据保存失败` }
          }
        }
        return { outcome: error.kind === "waf" ? "captcha" : "failed", message: error.message }
      }
      return { outcome: "failed", message: "签到请求或本地状态处理失败，请检查代理及凭据存储" }
    }
  }

  function failure(action, message) {
    return action === "usage" ? { error: message, signIn: "kept", windows: [] }
      : { outcome: "failed", message }
  }

  async function accountOperation(action, getAuth, signal) {
    const initial = await getAuth()
    if (initial?.type !== "api" || typeof initial.key !== "string") {
      return failure(action, "请先导入 AnyRouter 凭据")
    }
    const account = accountKey(initial)
    let state = inflight.get(account)
    if (state?.[action]) return state[action]
    if (!state) { state = {}; inflight.set(account, state) }
    const run = async () => {
      const auth = await getAuth()
      if (auth?.type !== "api" || typeof auth.key !== "string"
          || accountKey(auth) !== account) {
        return failure(action, "等待期间账号登录信息已改变，请重新操作")
      }
      if (signal?.aborted) return failure(action, "请求已取消")
      return action === "usage" ? readUsage(auth, getAuth, signal) : runCheckin(auth, getAuth, signal)
    }
    // Different operations share a queue, same operations share a result.
    // A queued check-in reads freshly persisted cookies after an in-flight usage query.
    const pending = state.tail ? state.tail.then(run, run) : run()
    state[action] = pending
    state.tail = pending
    try { return await pending }
    finally {
      if (state[action] === pending) delete state[action]
      if (!state.usage && !state.checkin) inflight.delete(account)
    }
  }

  function accountKey(auth) {
    return `${auth.metadata?.origin}\n${auth.metadata?.apiKeyId ?? auth.metadata?.userId}`
  }

  function safeMessage(error, fallback) {
    return error instanceof AnyRouterError ? error.message : fallback
  }

  /** @param {string} apiKey 模型 Key；返回不可逆摘要，用作账号身份和显示标识。 */
  function keyID(apiKey) {
    const hasher = new Bun.CryptoHasher("sha256")
    hasher.update(apiKey)
    return Array.from(hasher.digest(), byte => byte.toString(16).padStart(2, "0")).join("")
  }

  function cardActions(saved) {
    if (magpie?.cardActions !== true) return undefined
    return [{ id: "console", label: "官网控制台" },
      ...(saved.apiKey ? [{ id: "models", label: "检查模型" }] : []),
      { id: "diagnose", label: "连接诊断" },
      ...(saved.accessToken ? [{ id: "checkin", label: "手动签到", confirm: "检查 PAT 账号状态，必要时提交一次签到。" }] : [])]
  }

  function decorate(result, saved, auth, available) {
    result.actions = cardActions(saved)
    const health = saved.apiKey && modelHealth.get(accountKey(auth))
    if (saved.apiKey) result.windows.push({ name: "模型连接", aside: true,
      display: health ? `已发现 ${health.count} 个可调用模型（${health.at}）` : "已导入模型 API Key；可点击检查模型" })
    result.windows.push({ name: "查询时间", display: new Date().toISOString(), aside: true })
    const threshold = options.lowBalanceUSD ?? 5
    if (Number.isFinite(threshold) && threshold >= 0 && available !== undefined && available / 500000 < threshold) {
      result.windows.push({ name: "余额提醒", display: `余额低于 $${threshold}：${formatUSD(available)}`, aside: true })
    }
    return result
  }

  function monitoringWindows(user, today, separate = false) {
    const prefix = separate ? "PAT 账号" : ""
    const source = today.source === "logs" ? "（消费日志汇总）" : ""
    const daily = today.error ? `不可用：${today.error}` : `${formatUSD(today.quota)}${source}`
    return [{ name: `${prefix}累计消耗`, display: formatUSD(user.used_quota), aside: true },
      { name: `${prefix}余额`, balance: user.quota / 500000, unit: "USD", display: formatUSD(user.quota),
        ...(separate ? { aside: true } : {}) },
      { name: `${prefix}今日消耗`, display: `${daily}（${today.date}，北京时间）`, aside: true }]
  }

  async function readAPIUsage(auth, saved, getAuth, signal) {
    const opts = requestOptions(auth, signal)
    let credential = auth.key, available
    const result = { user: auth.metadata?.email, plan: "模型 API Key", signIn: "kept", windows: [] }
    try {
      const keyResult = await queryKeyUsage(opts)
      credential = keyResult.credential
      const usage = keyResult.usage
      result.plan = usage.unlimited_quota ? "API Key 无限额" : "API Key 独立额度"
      result.windows.push({ name: "API Key 累计消耗", display: formatUSD(usage.total_used), aside: true })
      if (!usage.unlimited_quota) {
        available = usage.total_available
        result.balance = formatUSD(available)
        result.windows.push({ name: "API Key 余额", balance: available / 500000, unit: "USD", display: result.balance })
      } else result.windows.push({ name: "API Key 额度", display: "无限额（不等于账号余额无限）", aside: true })
      if (usage.user_quota) {
        available = usage.unlimited_quota ? usage.user_quota.total_available : Math.min(available, usage.user_quota.total_available)
        result.windows.push({ name: "模型 Key 所属账号余额", balance: usage.user_quota.total_available / 500000,
          unit: "USD", display: formatUSD(usage.user_quota.total_available), aside: true })
        if (!usage.unlimited_quota) result.windows.find(window => window.name === "API Key 余额").aside = true
        result.balance = formatUSD(available)
        result.windows.push({ name: "可调用余额", balance: available / 500000, unit: "USD", display: result.balance })
      }
      if (usage.expires_at > 0) {
        result.until = new Date(usage.expires_at * 1000).toISOString()
        if (usage.expires_at * 1000 <= Date.now()) result.signIn = "expired"
      }
    } catch (error) {
      if (error instanceof AnyRouterError && error.credential) credential = error.credential
      result.signIn = error instanceof AnyRouterError && error.kind === "expired" ? "expired" : "kept"
      result.windows.push({ name: "API Key 用量", aside: true,
        display: `不可用：${safeMessage(error, "无法读取模型 Key 额度；不以零余额代替")}` })
    }
    if (saved.accessToken) {
      try {
        const monitor = await queryUsage({ ...opts, credential })
        credential = monitor.credential
        result.windows.push(...monitoringWindows(monitor.user, monitor.today, true))
        result.windows.push({ name: "PAT 账号监控", display: `用户 ${monitor.user.id}；独立监控，不推断与模型 Key 属于同一账号`, aside: true })
      } catch (error) {
        if (error instanceof AnyRouterError && error.credential) credential = error.credential
        result.windows.push({ name: "PAT 账号监控", aside: true,
          display: `不可用：${safeMessage(error, "读取失败")}（不影响模型 API Key 调用）` })
      }
    }
    if (!await persist(auth, credential, getAuth)) {
      return { error: "登录信息在查询期间已更新，请重新查询", signIn: "kept", windows: [] }
    }
    return decorate(result, saved, auth, available)
  }

  /** @param {boolean} withKey 是否导入模型 Key；PAT 登录保留原有账号用途。 */
  function loginMethod(withKey) {
    return {
      type: "oauth", label: withKey ? "导入模型 API Key（可选 PAT 监控）" : "导入安全访问令牌（仅监控与签到）",
      prompts: withKey ? [
        { type: "password", key: "apiKey", message: "模型 API Key（不会回显；不能用 nap_ PAT 代替）" },
        { type: "password", key: "accessToken", message: "可选 PAT（可留空；监控其对应账号，不推断为模型 Key 所属账号）" },
        { type: "text", key: "label", message: "账号名称（可留空，默认使用密钥摘要标识）" },
      ] : [{ type: "password", key: "accessToken", message: "安全访问令牌（nap_ 开头，不会回显）",
        validate: value => typeof value === "string" && /^nap_[A-Za-z0-9]{43}$/.test(value.trim()) ? undefined : "请输入完整的 nap_ 安全访问令牌" }],
      async authorize(inputs, { signal } = {}) {
        let baseURL, credential
        try {
          baseURL = configuredBase()
          credential = withKey ? importAPIKey(inputs?.apiKey, inputs?.accessToken) : importAccessToken(inputs?.accessToken)
        } catch (error) { return { type: "failed", error: safeMessage(error, "登录配置无效") } }
        return {
          url: "", method: "auto", instructions: "正在通过只读接口验证凭据；不会调用模型或签到。",
          async callback(_code, callbackOptions = {}) {
            try {
              const opts = { credential, baseURL, userAgent: options.userAgent ?? DEFAULT_USER_AGENT,
                signal: callbackOptions.signal ?? signal }
              let user, apiKeyId, monitoringWarning
              if (withKey) {
                const discovered = await queryModels(opts)
                credential = discovered.credential
                const catalog = modelCatalog(discovered.models, baseURL, options.models)
                if (Object.keys(catalog).length === 0) throw new AnyRouterError("scope", "该模型 API Key 没有可调用的文本模型")
                apiKeyId = keyID(readCredential(credential).apiKey)
                modelHealth.set(`${baseURL}\n${apiKeyId}`, { count: Object.keys(catalog).length, at: new Date().toISOString() })
              }
              if (readCredential(credential).accessToken) {
                try {
                  const monitor = await queryBalance({ ...opts, credential })
                  credential = monitor.credential
                  user = monitor.user
                } catch (error) {
                  if (!withKey || (error instanceof AnyRouterError && error.kind === "cancelled")) throw error
                  if (error instanceof AnyRouterError && error.credential) credential = error.credential
                  monitoringWarning = safeMessage(error, "PAT 监控暂不可用；模型 Key 已验证")
                }
              }
              const label = withKey ? inputs?.label?.trim() || `AnyRouter API Key #${apiKeyId.slice(0, 10)}`
                : user.email || `AnyRouter #${user.id}`
              return { type: "success", key: credential, metadata: { origin: baseURL, email: label,
                ...(monitoringWarning ? { monitoringWarning } : {}),
                ...(apiKeyId ? { apiKeyId } : {}), ...(user ? { userId: String(user.id), username: user.username || "" } : {}) } }
            } catch (error) { return { type: "failed", error: safeMessage(error, "验证凭据失败，未保存") } }
          },
        }
      },
    }
  }

  /** 用 PAT 自动读取该账号自己的模型 Key；多个可用 Key 时必须指定名称或 ID，从不猜测。 */
  function readKeyMethod() {
    return {
      type: "oauth", label: "从账号读取模型 Key（推荐）",
      prompts: [
        { type: "password", key: "accessToken", message: "安全访问令牌（nap_ 开头；需 api_key:read 与 api_key:reveal）",
          validate: value => typeof value === "string" && /^nap_[A-Za-z0-9]{43}$/.test(value.trim())
            ? undefined : "请输入完整的 nap_ 安全访问令牌" },
        { type: "text", key: "keyName", message: "模型 Key 名称或 ID（留空自动选择唯一可用 Key）" },
        { type: "text", key: "label", message: "账号名称（可留空，默认使用官网账号名）" },
      ],
      async authorize(inputs, { signal } = {}) {
        let baseURL, credential
        try {
          baseURL = configuredBase()
          credential = importAccessToken(inputs?.accessToken)
        } catch (error) { return { type: "failed", error: safeMessage(error, "登录配置无效") } }
        return {
          url: "", method: "auto", instructions: "只读验证 PAT 并读取该账号已有的模型 Key；不会创建 Key、调用模型或签到。",
          async callback(_code, callbackOptions = {}) {
            const opts = { credential, baseURL, userAgent: options.userAgent ?? DEFAULT_USER_AGENT,
              signal: callbackOptions.signal ?? signal }
            try {
              const balance = await queryBalance(opts)
              credential = balance.credential
              const user = balance.user
              let listed
              try {
                listed = await queryModelKeys({ ...opts, credential })
                credential = listed.credential
              } catch (error) {
                if (error instanceof AnyRouterError && error.kind === "scope") {
                  throw new AnyRouterError("scope",
                    "PAT 缺少读取模型 Key 的权限：需要 api_key:read（列出）与 api_key:reveal（读取）；也可改用手动导入模型 Key")
                }
                throw error
              }
              const usable = listed.keys.filter(entry => entry.usable)
              if (usable.length === 0) {
                throw new AnyRouterError("config", "该账号没有可用的模型 Key，请先在官网创建或启用一个")
              }
              const describe = key => `${key.name || "未命名"}#${key.id}`
              const wanted = inputs?.keyName?.trim()
              let chosen
              if (wanted) {
                chosen = usable.find(key => String(key.id) === wanted)
                  || usable.find(key => key.name.toLowerCase() === wanted.toLowerCase())
                if (!chosen) {
                  throw new AnyRouterError("config",
                    `没有找到可用的模型 Key「${wanted}」；可选：${usable.slice(0, 6).map(describe).join("、")}`)
                }
              } else if (usable.length === 1) {
                chosen = usable[0]
              } else {
                throw new AnyRouterError("config",
                  `账号有 ${usable.length} 个可用模型 Key，请输入名称或 ID：${usable.slice(0, 6).map(describe).join("、")}`)
              }
              const revealed = await revealModelKey({ ...opts, credential }, chosen.id)
              credential = importAPIKey(revealed.apiKey, inputs?.accessToken)
              const discovered = await queryModels({ ...opts, credential })
              credential = discovered.credential
              const catalog = modelCatalog(discovered.models, baseURL, options.models)
              if (Object.keys(catalog).length === 0) {
                throw new AnyRouterError("scope", `模型 Key「${describe(chosen)}」没有可调用的文本模型`)
              }
              const apiKeyId = keyID(readCredential(credential).apiKey)
              modelHealth.set(`${baseURL}\n${apiKeyId}`,
                { count: Object.keys(catalog).length, at: new Date().toISOString() })
              return { type: "success", key: credential, metadata: { origin: baseURL,
                email: inputs?.label?.trim() || user.email || `AnyRouter #${user.id}`,
                apiKeyId, userId: String(user.id), username: user.username || "", keyName: chosen.name } }
            } catch (error) {
              return { type: "failed", error: safeMessage(error, "读取账号模型 Key 失败，未保存") }
            }
          },
        }
      },
    }
  }

  return {
    config: async config => {
      config.provider ??= {}
      config.provider[PROVIDER] ??= { name: "AnyRouter 模型与用量", api: `${configuredBase()}/v1`,
        npm: "@ai-sdk/openai-compatible", models: {}, passthrough: true }
    },
    provider: {
      id: PROVIDER,
      async models(provider, { auth, signal } = {}) {
        if (!auth || auth.type !== "api") return {}
        const saved = readCredential(auth.key)
        if (!saved.apiKey) {
          throw new AnyRouterError("config",
            "该账号缺少模型 API Key；请从账号重新读取或手动导入模型 Key，然后刷新模型列表")
        }
        const opts = requestOptions(auth, signal)
        try {
          const found = await queryModels(opts)
          const catalog = modelCatalog(found.models, opts.baseURL, { ...provider.models, ...options.models })
          if (Object.keys(catalog).length === 0) {
            throw new AnyRouterError("scope", "该模型 API Key 当前没有可调用的文本模型")
          }
          modelHealth.set(accountKey(auth), { count: Object.keys(catalog).length, at: new Date().toISOString() })
          return catalog
        } catch (error) {
          if (error instanceof AnyRouterError && error.kind === "expired") error.signIn = "expired"
          throw error
        }
      },
    },
    auth: {
      provider: PROVIDER,
      methods: [readKeyMethod(), loginMethod(false), loginMethod(true)],
      /** @param {object} a 新导入账号；@param {object} b 已保存账号，显示名称不参与身份比较。 */
      same(a, b) {
        if (a?.type !== "api" || b?.type !== "api" || !a.metadata?.origin || a.metadata.origin !== b.metadata?.origin) return false
        try {
          const left = readCredential(a.key), right = readCredential(b.key)
          if (left.apiKey || right.apiKey) return !!left.apiKey && left.apiKey === right.apiKey
          return !!a.metadata.userId && a.metadata.userId === b.metadata.userId
        } catch { return false }
      },
      async loader(getAuth) {
        const auth = await getAuth()
        requestOptions(auth)
        const saved = readCredential(auth.key)
        if (!saved.apiKey) throw new AnyRouterError("config", "该账号仅导入 PAT，模型调用还需要模型 API Key")
        return { apiKey: saved.apiKey, fetch: createModelFetch(getAuth, configuredBase(),
          { responsesTransform: options.responsesCompat === false ? undefined : prepareResponsesBody }) }
      },
      async usage(getAuth, _provider, { signal } = {}) {
        return accountOperation("usage", getAuth, signal)
      },
      async checkin(getAuth, _provider, { signal } = {}) {
        return accountOperation("checkin", getAuth, signal)
      },
      async action(getAuth, _provider, { id, signal } = {}) {
        const auth = await getAuth()
        const opts = requestOptions(auth, signal)
        const saved = readCredential(auth.key)
        if (id === "console") return { url: `${opts.baseURL}/dashboard` }
        if (id === "models" && saved.apiKey) {
          const found = await queryModels(opts)
          const catalog = modelCatalog(found.models, opts.baseURL, options.models)
          modelHealth.set(accountKey(auth), { count: Object.keys(catalog).length, at: new Date().toISOString() })
          return { message: `发现 ${Object.keys(catalog).length} 个可调用模型：${Object.keys(catalog).slice(0, 6).join("、")}`.slice(0, 300) }
        }
        if (id === "diagnose") {
          const messages = []
          if (saved.apiKey) {
            try {
              const found = await queryModels(opts)
              messages.push(`模型 API Key：可访问 ${Object.keys(modelCatalog(found.models, opts.baseURL, options.models)).length} 个模型`)
            } catch (error) { messages.push(`模型连接：${safeMessage(error, "查询失败")}`) }
            try { await queryKeyUsage(opts); messages.push("API Key 用量：可读取") }
            catch (error) { messages.push(`Key 用量：${safeMessage(error, "查询失败")}`) }
          }
          if (saved.accessToken) {
            try { const monitor = await queryBalance(opts); messages.push(`PAT 监控：用户 ${monitor.user.id} 验证成功`) }
            catch (error) { messages.push(`PAT 监控：${safeMessage(error, "查询失败")}`) }
          }
          return { message: messages.join("；").slice(0, 300) }
        }
        if (id === "checkin" && saved.accessToken) {
          const result = await accountOperation("checkin", getAuth, signal)
          if (result.outcome !== "claimed" && result.outcome !== "done") throw new AnyRouterError("upstream", result.message)
          return { message: result.message }
        }
        throw new AnyRouterError("config", "该账号不支持此卡片操作")
      },
    },
  }
}

export default { id: PROVIDER, server: AnyRouterBalancePlugin }
