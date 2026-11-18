import { AnyRouterError, DEFAULT_BASE_URL, DEFAULT_USER_AGENT,
  checkIn, formatUSD, importCookie, normalizeBaseURL, queryBalance, queryUsage } from "./session.mjs"

const PROVIDER = "anyrouter-balance"

async function AnyRouterBalancePlugin({ client }, options = {}) {
  const inflight = new Map()
  const configuredBase = () => normalizeBaseURL(options.baseURL ?? DEFAULT_BASE_URL)

  function requestOptions(auth, signal) {
    const baseURL = configuredBase()
    if (auth.metadata?.origin !== baseURL) {
      throw new AnyRouterError("config", "服务地址与登录时不同；为防止凭据外发，请在新地址重新导入 Cookie")
    }
    return { credential: auth.key, userId: auth.metadata?.userId, baseURL,
      userAgent: auth.metadata?.userAgent ?? DEFAULT_USER_AGENT, signal }
  }

  async function persist(snapshot, credential, getAuth) {
    const current = await getAuth()
    // A finished old request must not replace a newly imported login or revive a logout.
    if (!current || current.key !== snapshot.key) return false
    const accountId = current.metadata?.email ?? `AnyRouter #${current.metadata?.userId}`
    const uid = current.metadata?.userId
    if (credential === current.key && current.accountId === accountId && current.uid === uid) return true
    await client.auth.set({ path: { id: PROVIDER }, body: {
      ...current, key: credential, accountId, uid,
    } })
    return true
  }

  async function readUsage(auth, getAuth, signal) {
    try {
      const result = await queryUsage(requestOptions(auth, signal))
      if (!await persist(auth, result.credential, getAuth)) {
        return { error: "登录信息在查询期间已更新，请重新查询", signIn: "kept", windows: [] }
      }
      const user = result.user
      const today = result.today
      const sourceNote = today.source === "logs" ? "（消费日志汇总）" : ""
      const daily = today.error ? `不可用：${today.error}` : `${formatUSD(today.quota)}${sourceNote}`
      return {
        user: typeof user.username === "string" && user.username ? user.username : `AnyRouter #${user.id}`,
        balance: formatUSD(user.quota),
        signIn: today.kind === "expired" ? "expired" : "kept",
        windows: [
          { name: "累计消耗", display: formatUSD(user.used_quota), aside: true },
          // Numeric wallets let magpie record the balance trend and sum accounts.
          // No limit or percentage: the service does not report a total allowance.
          { name: "余额", balance: user.quota / 500000, unit: "USD",
            display: formatUSD(user.quota) },
          { name: "今日消耗", display: `${daily}（${today.date}，北京时间）`, aside: true },
        ],
      }
    } catch (error) {
      if (error instanceof AnyRouterError) {
        if (error.credential && !await persist(auth, error.credential, getAuth)) {
          return { error: "登录信息在查询期间已更新，请重新查询", signIn: "kept", windows: [] }
        }
        return { error: error.message, signIn: error.kind === "expired" ? "expired" : "kept", windows: [] }
      }
      // Never include unexpected error text: it may contain credential or proxy URLs.
      return { error: "读取或保存余额状态失败，请检查本地凭据存储", signIn: "kept", windows: [] }
    }
  }

  async function runCheckin(auth, getAuth, signal) {
    let completed
    try {
      const result = await checkIn(requestOptions(auth, signal))
      completed = result.result
      if (!await persist(auth, result.credential, getAuth)) {
        return { ...completed, message: `${completed.message ?? ""}；登录信息已更新，旧 Cookie 未保存` }
      }
      return completed
    } catch (error) {
      // A successful POST stays successful even if local credential persistence fails.
      if (completed) return { ...completed, message: `${completed.message ?? ""}；本地凭据保存失败` }
      if (error instanceof AnyRouterError) {
        if (error.credential) {
          try {
            if (!await persist(auth, error.credential, getAuth)) {
              return { outcome: "failed", message: "登录信息已更新，未覆盖新凭据；请重新检查签到状态" }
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
      return failure(action, "请先导入 AnyRouter 登录 Cookie")
    }
    const account = `${initial.metadata?.origin}\n${initial.metadata?.userId}`
    let state = inflight.get(account)
    if (state?.[action]) return state[action]
    if (!state) { state = {}; inflight.set(account, state) }
    const run = async () => {
      const auth = await getAuth()
      if (auth?.type !== "api" || typeof auth.key !== "string"
          || `${auth.metadata?.origin}\n${auth.metadata?.userId}` !== account) {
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

  return {
    config: async config => {
      config.provider ??= {}
      config.provider[PROVIDER] ??= {
        name: "AnyRouter 余额与签到", api: configuredBase(), models: {},
      }
    },
    auth: {
      provider: PROVIDER,
      methods: [{
        // The interactive callback can return a key; magpie saves it as an API credential.
        // This imports a browser session, not OAuth and not a fictional refresh token.
        type: "oauth", label: "导入登录 Cookie（只读验证）",
        prompts: [
          { type: "password", key: "cookie", message: "完整登录 Cookie（包含 session，不会回显）",
            validate: value => typeof value === "string" && value.trim() && !/[\r\n]/.test(value) ? undefined : "请填写单个账号的完整 Cookie" },
          { type: "text", key: "userId", message: "AnyRouter 用户 ID（浏览器 New-Api-User 请求头）",
            validate: value => /^[1-9]\d*$/.test(value ?? "") ? undefined : "用户 ID 必须是正整数" },
          { type: "text", key: "userAgent", message: "浏览器 User-Agent（可留空使用默认值）" },
        ],
        async authorize(inputs, { signal } = {}) {
          let baseURL, credential, userAgent
          try {
            baseURL = configuredBase()
            credential = importCookie(inputs?.cookie, baseURL)
            userAgent = inputs?.userAgent?.trim() || options.userAgent || DEFAULT_USER_AGENT
          } catch (error) {
            return { type: "failed", error: error instanceof AnyRouterError ? error.message : "登录配置无效" }
          }
          return {
            url: "", method: "auto", instructions: "正在验证 Cookie 并只读查询余额；不会签到。",
            async callback(_code, callbackOptions = {}) {
              try {
                const result = await queryBalance({ credential, userId: inputs?.userId,
                  baseURL, userAgent, signal: callbackOptions.signal ?? signal })
                const user = result.user
                return {
                  type: "success", key: result.credential,
                  metadata: { origin: baseURL, userId: String(user.id), userAgent,
                    email: typeof user.email === "string" && user.email ? user.email : `AnyRouter #${user.id}`,
                    username: typeof user.username === "string" ? user.username : "" },
                }
              } catch (error) {
                return { type: "failed", error: error instanceof AnyRouterError ? error.message : "验证登录失败，未保存凭据" }
              }
            },
          }
        },
      }],
      async usage(getAuth, _provider, { signal } = {}) {
        return accountOperation("usage", getAuth, signal)
      },
      async checkin(getAuth, _provider, { signal } = {}) {
        return accountOperation("checkin", getAuth, signal)
      },
    },
  }
}

export default { id: PROVIDER, server: AnyRouterBalancePlugin }
