/**
 * User-owned node import and subscription manager.
 *
 * Stores pasted v2ray links and subscription URLs under the DSH home
 * directory. It does not read or modify any local VPN client configuration.
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { parseBody, probeNodes } from './public-nodes.js'

function sanitize(node) {
  return {
    id: node.id,
    remark: node.remark,
    protocol: node.protocol,
    address: node.address,
    port: node.port,
    network: node.network,
    security: node.security,
    source: node.source ?? 'own',
    tcpMs: node.tcpMs,
    tlsMs: node.tlsMs,
    error: node.error,
  }
}

function normalizeInterval(value, fallback) {
  const number = Number(value)
  if (!Number.isFinite(number)) return fallback
  return Math.max(60000, Math.min(24 * 60 * 60 * 1000, number))
}

async function fetchText(url, timeoutMs = 20000) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(new Error('subscription timeout')), timeoutMs)
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: { 'user-agent': 'dsh-node-tune-subscription/1.4', accept: 'text/plain,*/*' },
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return await response.text()
  } finally {
    clearTimeout(timer)
  }
}

export function createOwnNodeService(rawConfig) {
  const config = rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {}
  const file = config.path || path.join(os.homedir(), '.dsh', 'node-tune', 'own-nodes.json')
  const subscriptionsFile = config.subscriptionsFile || path.join(os.homedir(), '.dsh', 'node-tune', 'subscriptions.json')
  let nodes = []
  let updatedAt = null
  let lastProbe = null
  let subscriptions = []
  let subscriptionAuto = true
  let subscriptionIntervalMs = 30 * 60 * 1000
  let subscriptionTimer = null
  let subscriptionBootTimer = null

  function load() {
    try {
      if (!fs.existsSync(file)) return
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'))
      if (Array.isArray(parsed.nodes)) nodes = parsed.nodes.filter(node => node !== null && typeof node === 'object')
      updatedAt = parsed.updatedAt ?? null
    } catch {}
  }

  function save() {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    updatedAt = new Date().toISOString()
    fs.writeFileSync(file, `${JSON.stringify({ updatedAt, nodes }, null, 2)}\n`, 'utf8')
  }

  function loadSubscriptions() {
    try {
      if (!fs.existsSync(subscriptionsFile)) return
      const parsed = JSON.parse(fs.readFileSync(subscriptionsFile, 'utf8'))
      if (Array.isArray(parsed.items)) subscriptions = parsed.items.filter(item => item !== null && typeof item === 'object')
      if (parsed.auto !== undefined) subscriptionAuto = parsed.auto !== false
      if (parsed.intervalMs !== undefined) subscriptionIntervalMs = normalizeInterval(parsed.intervalMs, subscriptionIntervalMs)
    } catch {}
  }

  function saveSubscriptions() {
    fs.mkdirSync(path.dirname(subscriptionsFile), { recursive: true })
    fs.writeFileSync(subscriptionsFile, `${JSON.stringify({
      auto: subscriptionAuto,
      intervalMs: subscriptionIntervalMs,
      items: subscriptions,
    }, null, 2)}\n`, 'utf8')
  }

  function list() {
    return {
      file,
      updatedAt,
      count: nodes.length,
      nodes: nodes.map(sanitize),
    }
  }

  function importText(text) {
    const parsed = parseBody(String(text ?? ''), { id: 'own' })
    if (parsed.length === 0) return { ok: false, error: '没有解析到节点；请粘贴 vmess/vless/trojan/ss 链接或 Base64 订阅' }
    const existing = new Map(nodes.map(node => [node.id, node]))
    let added = 0
    for (const node of parsed) {
      if (!existing.has(node.id)) added += 1
      existing.set(node.id, node)
    }
    nodes = [...existing.values()]
    save()
    return { ok: true, imported: parsed.length, added, total: nodes.length, nodes: nodes.map(sanitize) }
  }

  async function probe(samples = 1, timeoutMs = 2500) {
    if (nodes.length === 0) return { ok: false, error: '还没有导入节点' }
    const results = await probeNodes(nodes, Math.max(1, Math.min(3, samples)), Math.max(500, Math.min(10000, timeoutMs)), nodes.length)
    lastProbe = results
    return {
      ok: true,
      count: results.length,
      results: results.map(node => ({ ...sanitize(node), tcpMs: node.tcpMs, tlsMs: node.tlsMs, error: node.error })),
    }
  }

  function best() {
    const list = lastProbe === null ? [] : lastProbe
    const good = list.filter(node => node.error === undefined || node.error === null)
    return good.length === 0 ? null : sanitize(good[0])
  }

  function clear() {
    nodes = []
    lastProbe = null
    try {
      if (fs.existsSync(file)) fs.unlinkSync(file)
    } catch {}
    return list()
  }

  function listSubscriptions() {
    return {
      file: subscriptionsFile,
      auto: subscriptionAuto,
      intervalMs: subscriptionIntervalMs,
      count: subscriptions.length,
      items: subscriptions.map(item => ({
        id: item.id,
        name: item.name,
        url: item.url,
        autoUpdate: item.autoUpdate !== false,
        lastUpdated: item.lastUpdated ?? null,
        lastError: item.lastError ?? null,
        nodeCount: item.nodeCount ?? 0,
      })),
    }
  }

  async function updateSubscription(id) {
    const item = subscriptions.find(entry => entry.id === id)
    if (item === undefined) return { ok: false, error: `找不到订阅 ${id}` }
    try {
      const content = await fetchText(item.url, Number(config.subscriptionTimeoutMs ?? 20000))
      const parsed = parseBody(content, { id: `sub:${item.id}` })
      if (parsed.length === 0) throw new Error('订阅没有解析到节点')
      nodes = nodes.filter(node => node.source !== `sub:${item.id}`)
      nodes.push(...parsed)
      item.lastUpdated = new Date().toISOString()
      item.lastError = null
      item.nodeCount = parsed.length
      save()
      saveSubscriptions()
      return { ok: true, subscription: listSubscriptions().items.find(entry => entry.id === id), count: parsed.length }
    } catch (error) {
      item.lastError = error instanceof Error ? error.message : String(error)
      item.lastUpdated = new Date().toISOString()
      saveSubscriptions()
      return { ok: false, error: item.lastError, subscription: listSubscriptions().items.find(entry => entry.id === id) }
    }
  }

  async function addSubscription(name, url, autoUpdate = true) {
    const value = String(url ?? '').trim()
    if (!/^https?:\/\//i.test(value)) return { ok: false, error: '订阅地址必须是 http(s) URL' }
    const item = {
      id: randomUUID(),
      name: String(name ?? '').trim() || value,
      url: value,
      autoUpdate: autoUpdate !== false,
      lastUpdated: null,
      lastError: null,
      nodeCount: 0,
    }
    subscriptions.push(item)
    saveSubscriptions()
    const result = await updateSubscription(item.id)
    return { ...result, id: item.id, subscriptions: listSubscriptions() }
  }

  function removeSubscription(id) {
    const index = subscriptions.findIndex(entry => entry.id === id)
    if (index === -1) return { ok: false, error: `找不到订阅 ${id}` }
    subscriptions.splice(index, 1)
    nodes = nodes.filter(node => node.source !== `sub:${id}`)
    save()
    saveSubscriptions()
    return { ok: true, subscriptions: listSubscriptions() }
  }

  function setSubscriptionAuto(id, autoUpdate) {
    const item = subscriptions.find(entry => entry.id === id)
    if (item === undefined) return { ok: false, error: `找不到订阅 ${id}` }
    item.autoUpdate = autoUpdate !== false
    saveSubscriptions()
    return { ok: true, subscriptions: listSubscriptions() }
  }

  function setSubscriptionSettings(next) {
    if (next !== null && typeof next === 'object') {
      if (next.auto !== undefined) subscriptionAuto = next.auto !== false
      if (next.intervalMs !== undefined) subscriptionIntervalMs = normalizeInterval(next.intervalMs, subscriptionIntervalMs)
    }
    saveSubscriptions()
    stopAuto()
    if (subscriptionAuto) startAuto()
    return listSubscriptions()
  }

  async function updateAllSubscriptions() {
    const results = []
    for (const item of subscriptions) {
      if (item.autoUpdate === false) continue
      results.push({ id: item.id, ...(await updateSubscription(item.id)) })
    }
    return { ok: true, updated: results.length, results }
  }

  function startAuto() {
    if (!subscriptionAuto) return
    stopAuto()
    const run = () => {
      updateAllSubscriptions().catch(error => console.log(`[dsh-node-tune] subscription update failed: ${error instanceof Error ? error.message : String(error)}`))
    }
    subscriptionBootTimer = setTimeout(run, 5000)
    subscriptionBootTimer.unref?.()
    subscriptionTimer = setInterval(run, subscriptionIntervalMs)
    subscriptionTimer.unref?.()
  }

  function stopAuto() {
    if (subscriptionTimer !== null) clearInterval(subscriptionTimer)
    if (subscriptionBootTimer !== null) clearTimeout(subscriptionBootTimer)
    subscriptionTimer = null
    subscriptionBootTimer = null
  }

  load()
  loadSubscriptions()
  return {
    list,
    importText,
    probe,
    best,
    clear,
    listSubscriptions,
    addSubscription,
    updateSubscription,
    removeSubscription,
    setSubscriptionAuto,
    setSubscriptionSettings,
    updateAllSubscriptions,
    startAuto,
    stopAuto,
    file,
    subscriptionsFile,
  }
}
