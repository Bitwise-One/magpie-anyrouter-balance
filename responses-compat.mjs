const callTypes = new Map([
  ["function_call", "function_call_output"],
  ["custom_tool_call", "custom_tool_call_output"],
  ["tool_search_call", "tool_search_output"],
])
const outputTypes = new Set(callTypes.values())
const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value)
const hasName = tool => typeof tool.name === "string" && tool.name.trim() !== ""

/** 判断工具是否携带完整定义；tool 为请求中的工具对象。 */
function isCompleteDefinition(tool) {
  if (!isObject(tool) || !hasName(tool)) return false
  if (tool.type === "function") return isObject(tool.parameters)
  if (tool.type === "custom") return isObject(tool.format)
  if (tool.type === "namespace") {
    return Array.isArray(tool.tools) && tool.tools.every(isCompleteDefinition)
  }
  return false
}

/** 规范化已携带的工具定义；tools 为工具数组，返回是否发生修改。 */
function normalizeDefinitions(tools) {
  if (!Array.isArray(tools)) return false
  let changed = false
  for (const tool of tools) {
    if (!isObject(tool)) continue
    if (tool.type === "namespace") {
      if (hasName(tool) && (typeof tool.description !== "string" || tool.description.trim() === "")) {
        tool.description = `Tools in the ${tool.name} namespace.`
        changed = true
      }
      if (normalizeDefinitions(tool.tools)) changed = true
    }
    // 自定义工具及路由内置工具保持原样；骨架声明不能假装已加载。
    if ((tool.type === "function" || tool.type === "namespace")
      && Object.hasOwn(tool, "defer_loading") && isCompleteDefinition(tool)) {
      delete tool.defer_loading
      changed = true
    }
  }
  return changed
}

/** 收集命名空间限定的叶工具名称；tools 为工具数组，prefix 为父命名空间。 */
function discoveredNames(tools, prefix = "") {
  const names = []
  for (const tool of tools) {
    if (!isObject(tool) || !hasName(tool)) continue
    const name = prefix + tool.name
    if (tool.type === "namespace" && Array.isArray(tool.tools)) {
      names.push(...discoveredNames(tool.tools, name + "."))
    } else {
      names.push(name)
    }
  }
  return names
}

/** @param {object[]} tools 同组搜索得到的定义；同名命名空间合并，冲突定义不猜测。 */
function mergeDefinitions(tools) {
  const merged = [], byName = new Map()
  for (const tool of tools) {
    if (!isObject(tool) || !hasName(tool)) { merged.push(tool); continue }
    const key = `${tool.type}\n${tool.name}`
    const previous = byName.get(key)
    if (!previous) {
      const entry = tool.type === "namespace" && Array.isArray(tool.tools)
        ? { ...tool, tools: mergeDefinitions(tool.tools) } : tool
      if (entry.tools === null) return null
      merged.push(entry)
      byName.set(key, entry)
    } else if (tool.type === "namespace" && Array.isArray(tool.tools) && Array.isArray(previous.tools)) {
      previous.tools = mergeDefinitions([...previous.tools, ...tool.tools])
      if (previous.tools === null) return null
    } else if (JSON.stringify(previous) !== JSON.stringify(tool)) return null
  }
  return merged
}

/** 转换完整搜索交换；input 为历史数组，未完成或歧义的并行组不转换。 */
function convertSearchHistory(input) {
  const counts = new Map()
  const usedIDs = new Set(input.filter(isObject).map(item => item.id).filter(id => typeof id === "string"))
  for (const item of input) {
    if (!isObject(item) || (!callTypes.has(item.type) && !outputTypes.has(item.type))) continue
    const count = counts.get(item.call_id) ?? { calls: 0, outputs: 0 }
    if (callTypes.has(item.type)) count.calls++
    else count.outputs++
    counts.set(item.call_id, count)
  }

  const replacements = new Map()
  const additions = new Map()
  let group
  for (let index = 0; index < input.length; index++) {
    const item = input[index]
    if (!isObject(item)) continue
    if (callTypes.has(item.type)) {
      group ??= { pending: new Map(), searches: [], tools: [], valid: true, sawOutput: false }
      const count = counts.get(item.call_id)
      if (group.sawOutput || typeof item.call_id !== "string" || item.call_id === ""
        || count.calls !== 1 || count.outputs !== 1) group.valid = false
      group.pending.set(item.call_id, { item, index })
      continue
    }
    if (!outputTypes.has(item.type) || !group) continue
    group.sawOutput = true
    const call = group.pending.get(item.call_id)
    if (!call || callTypes.get(call.item.type) !== item.type) {
      group.valid = false
      continue
    }
    group.pending.delete(item.call_id)
    if (item.type === "tool_search_output") {
      if (!Array.isArray(item.tools)
        || (typeof call.item.arguments !== "string" && !isObject(call.item.arguments))) {
        group.valid = false
      } else {
        group.searches.push({ call, output: item, index })
        group.tools.push(...item.tools)
      }
    }
    if (group.pending.size !== 0) continue
    const discovered = group.valid && group.searches.length > 0 ? mergeDefinitions(group.tools) : null
    if (discovered !== null) {
      for (const search of group.searches) {
        const { execution: _execution, ...original } = search.call.item
        let id = original.id
        if (typeof id === "string" && id.startsWith("tsc_")) {
          const stem = "fc_" + id.slice(4)
          id = stem
          for (let suffix = 1; usedIDs.has(id); suffix++) id = `${stem}_search${suffix}`
          usedIDs.add(id)
        }
        replacements.set(search.call.index, {
          ...original, type: "function_call", ...(typeof id === "string" ? { id } : {}),
          name: "tool_search",
          arguments: typeof original.arguments === "string" ? original.arguments : JSON.stringify(original.arguments),
        })
        const { tools, execution: _outputExecution, ...output } = search.output
        const names = discoveredNames(tools)
        replacements.set(search.index, {
          ...output,
          type: "function_call_output",
          output: names.length > 0
            ? `Loaded tools available for this conversation. ${names.join(", ")}`
            : "Tool metadata search returned no tools.",
        })
      }
      if (discovered.length > 0) additions.set(index, { type: "additional_tools", role: "developer", tools: discovered })
    }
    group = undefined
  }
  if (replacements.size === 0) return input
  const compatible = []
  for (let index = 0; index < input.length; index++) {
    compatible.push(replacements.get(index) ?? input[index])
    if (additions.has(index)) compatible.push(additions.get(index))
  }
  return compatible
}

/**
 * 为 AnyRouter Responses 请求保守地规范化工具定义及完整的历史工具检索交换。
 * @param {string} bodyString 原始 JSON 请求体；非对象或无需修改时原样返回。
 * @returns {string} 兼容请求体；不回放推理、不删除检查点，也不触发网络请求或重试。
 */
export function prepareResponsesBody(bodyString) {
  if (typeof bodyString !== "string") return bodyString
  let body
  try { body = JSON.parse(bodyString) }
  catch { return bodyString }
  if (!isObject(body)) return bodyString

  let changed = normalizeDefinitions(body.tools)
  if (Array.isArray(body.input)) {
    for (const item of body.input) {
      if (isObject(item) && (item.type === "additional_tools" || item.type === "tool_search_output")) {
        if (normalizeDefinitions(item.tools)) changed = true
      }
    }
    const input = convertSearchHistory(body.input)
    if (input !== body.input) {
      body.input = input
      changed = true
    }
  }
  return changed ? JSON.stringify(body) : bodyString
}
