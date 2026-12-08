/**
 * Node Turbo — Host half.
 *
 * A small loopback reverse proxy for OpenAI-compatible model endpoints:
 *  - keeps a pool of TLS/TCP sockets warm against the upstream origin;
 *  - rewrites matching global fetch calls to the loopback relay, so provider
 *    adapters benefit without editing their baseURL;
 *  - exposes latency and pool health through a status endpoint and DSH tools.
 *
 * The proxy listens on 127.0.0.1 only and forwards request headers unchanged
 * except for hop-by-hop fields. It never logs or stores request bodies.
 */
import http from 'node:http'
import https from 'node:https'
import { performance } from 'node:perf_hooks'
import { URL } from 'node:url'
import { createV2rayNService, v2rayNTools } from './v2rayn.js'
import { createPublicNodeService, publicNodeTools } from './public-nodes.js'
import { createOwnNodeService } from './own-nodes.js'

const VERSION = '1.5.0'
const STATUS_PATH = '/__node_tune__/status'
const DEFAULT_CONFIG = {
  enabled: true,
  upstreams: [{ origin: 'https://api.example.com', port: 3219, apiBase: '/v1' }],
  warmConnections: 4,
  warmIntervalMs: 15000,
  requestTimeoutMs: 300000,
  interceptFetch: true,
  v2rayN: {},
  publicNodes: {
    auto: true,
    intervalMs: 1800000,
    probeMaxNodes: 40,
    probeSamples: 1,
    probeTimeoutMs: 2500,
  },
  ownNodes: {},
}

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

function log(message, detail) {
  const suffix = detail === undefined ? '' : ` ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`
  console.log(`[dsh-node-tune] ${message}${suffix}`)
}

function asPositiveInteger(value, fallback, min, max) {
  const number = Number(value)
  if (!Number.isFinite(number)) return fallback
  return Math.min(max, Math.max(min, Math.floor(number)))
}

function normalizeConfig(raw) {
  const input = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}
  const upstreamsInput = Array.isArray(input.upstreams) && input.upstreams.length > 0
    ? input.upstreams
    : DEFAULT_CONFIG.upstreams
  const seenPorts = new Set()
  const upstreams = []
  for (const [index, entry] of upstreamsInput.entries()) {
    if (entry === null || typeof entry !== 'object') continue
    let origin
    try {
      origin = new URL(String(entry.origin ?? '')).origin
    } catch {
      log('ignoring invalid upstream origin', String(entry.origin ?? ''))
      continue
    }
    const parsed = new URL(origin)
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      log('ignoring non-HTTP upstream', origin)
      continue
    }
    const fallbackPort = 3219 + index
    let port = asPositiveInteger(entry.port, fallbackPort, 1024, 65535)
    while (seenPorts.has(port)) port += 1
    if (port > 65535) port = 3219 + index
    seenPorts.add(port)
    const apiBaseInput = typeof entry.apiBase === 'string' ? entry.apiBase.trim() : '/v1'
    const apiBase = apiBaseInput === '' ? '' : `/${apiBaseInput.replace(/^\/+|\/+$/g, '')}`
    upstreams.push({ origin, port, apiBase })
  }
  if (upstreams.length === 0) upstreams.push({ ...DEFAULT_CONFIG.upstreams[0] })
  return {
    enabled: input.enabled !== false,
    upstreams,
    warmConnections: asPositiveInteger(input.warmConnections, DEFAULT_CONFIG.warmConnections, 0, 32),
    warmIntervalMs: asPositiveInteger(input.warmIntervalMs, DEFAULT_CONFIG.warmIntervalMs, 5000, 600000),
    requestTimeoutMs: asPositiveInteger(input.requestTimeoutMs, DEFAULT_CONFIG.requestTimeoutMs, 10000, 3600000),
    interceptFetch: input.interceptFetch !== false,
    v2rayN: input.v2rayN !== null && typeof input.v2rayN === 'object' ? { ...input.v2rayN } : {},
    publicNodes: {
      ...DEFAULT_CONFIG.publicNodes,
      ...(input.publicNodes !== null && typeof input.publicNodes === 'object' ? input.publicNodes : {}),
    },
    ownNodes: input.ownNodes !== null && typeof input.ownNodes === 'object' ? { ...input.ownNodes } : {},
  }
}

function filterHeaders(source) {
  const output = {}
  for (const [name, value] of Object.entries(source)) {
    if (HOP_BY_HOP.has(name.toLowerCase())) continue
    if (value !== undefined) output[name] = value
  }
  return output
}

function percentile(sorted, fraction) {
  if (sorted.length === 0) return null
  const index = Math.min(sorted.length - 1, Math.max(0, Math.floor((sorted.length - 1) * fraction)))
  return round(sorted[index])
}

function round(value) {
  return Number.isFinite(value) ? Math.round(value * 10) / 10 : null
}

function average(values) {
  if (values.length === 0) return null
  return round(values.reduce((sum, value) => sum + value, 0) / values.length)
}

function summarize(values) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b)
  if (sorted.length === 0) return { count: 0, avgMs: null, p50Ms: null, p95Ms: null, minMs: null, maxMs: null }
  return {
    count: sorted.length,
    avgMs: average(sorted),
    p50Ms: percentile(sorted, 0.5),
    p95Ms: percentile(sorted, 0.95),
    minMs: round(sorted[0]),
    maxMs: round(sorted[sorted.length - 1]),
  }
}

function countSockets(group) {
  let total = 0
  for (const list of Object.values(group ?? {})) {
    if (Array.isArray(list)) total += list.length
  }
  return total
}

function statusJson(relay) {
  const stats = relay.stats
  const ttfb = summarize(stats.firstByte)
  const total = summarize(stats.total)
  return {
    origin: relay.origin,
    localUrl: relay.localOrigin,
    port: relay.port,
    listening: relay.listening,
    listenError: relay.listenError,
    warmConnections: relay.warmConnections,
    freeSockets: countSockets(relay.agent.freeSockets),
    activeSockets: countSockets(relay.agent.sockets),
    pendingRequests: countSockets(relay.agent.requests),
    requests: stats.requests,
    errors: stats.errors,
    activeRequests: stats.active,
    lastError: stats.lastError,
    lastWarmAt: stats.lastWarmAt === null ? null : new Date(stats.lastWarmAt).toISOString(),
    warmOk: stats.warmOk,
    warmFail: stats.warmFail,
    firstByte: ttfb,
    total: total,
    uptimeSec: Math.round((Date.now() - stats.startedAt) / 1000),
  }
}

function statusPayload(relays, extra = {}) {
  return {
    ok: relays.some(relay => relay.listening),
    plugin: '@local/dsh-node-tune',
    version: VERSION,
    now: new Date().toISOString(),
    upstreams: relays.map(statusJson),
    ...extra,
  }
}

function jsonReply(res, status, value) {
  const body = Buffer.from(JSON.stringify(value))
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, OPTIONS',
    'access-control-allow-headers': 'content-type',
    'access-control-allow-private-network': 'true',
  })
  res.end(body)
}

function readRequestBody(req, limit = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', chunk => {
      size += chunk.length
      if (size > limit) {
        reject(new Error('request body too large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

async function handleNodeApi(req, res, ownNodes, publicNodes) {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, POST, DELETE, OPTIONS',
      'access-control-allow-headers': 'content-type',
      'access-control-allow-private-network': 'true',
    })
    res.end()
    return
  }
  try {
    const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    let body = null
    if (req.method === 'POST') {
      const raw = await readRequestBody(req)
      body = raw.trim() === '' ? {} : JSON.parse(raw)
    }

    if (pathname === '/__node_tune__/settings') {
      if (req.method === 'GET') {
        jsonReply(res, 200, { publicNodes: publicNodes.settings(), subscriptions: ownNodes.listSubscriptions() })
        return
      }
      if (req.method === 'POST') {
        if (body.publicNodes !== undefined) publicNodes.setSettings(body.publicNodes)
        if (body.subscriptions !== undefined) ownNodes.setSubscriptionSettings(body.subscriptions)
        jsonReply(res, 200, { publicNodes: publicNodes.settings(), subscriptions: ownNodes.listSubscriptions() })
        return
      }
    }

    if (pathname === '/__node_tune__/subscriptions') {
      if (req.method === 'GET') {
        jsonReply(res, 200, ownNodes.listSubscriptions())
        return
      }
      if (req.method === 'POST') {
        jsonReply(res, 200, await ownNodes.addSubscription(body.name ?? '', body.url ?? '', body.autoUpdate !== false))
        return
      }
    }

    if (pathname === '/__node_tune__/subscriptions/update-all' && req.method === 'POST') {
      jsonReply(res, 200, await ownNodes.updateAllSubscriptions())
      return
    }

    const subscriptionMatch = /^\/__node_tune__\/subscriptions\/([^/]+)(?:\/(update|auto))?$/.exec(pathname)
    if (subscriptionMatch !== null) {
      const id = decodeURIComponent(subscriptionMatch[1])
      const action = subscriptionMatch[2]
      if (action === 'update' && req.method === 'POST') {
        jsonReply(res, 200, await ownNodes.updateSubscription(id))
        return
      }
      if (action === 'auto' && req.method === 'POST') {
        jsonReply(res, 200, ownNodes.setSubscriptionAuto(id, body.autoUpdate !== false))
        return
      }
      if (action === undefined && req.method === 'DELETE') {
        jsonReply(res, 200, ownNodes.removeSubscription(id))
        return
      }
    }

    if (pathname === '/__node_tune__/public-refresh' && req.method === 'POST') {
      jsonReply(res, 200, await publicNodes.refresh())
      return
    }

    if (pathname === '/__node_tune__/own-nodes' || pathname.startsWith('/__node_tune__/own-nodes/')) {
      if (req.method === 'GET') {
        jsonReply(res, 200, ownNodes.list())
        return
      }
      if (req.method === 'DELETE') {
        jsonReply(res, 200, ownNodes.clear())
        return
      }
      if (req.method === 'POST') {
        if (pathname === '/__node_tune__/own-nodes/probe') {
          jsonReply(res, 200, await ownNodes.probe(Number(body.samples ?? 1), Number(body.timeoutMs ?? 2500)))
          return
        }
        jsonReply(res, 200, ownNodes.importText(body.text ?? ''))
        return
      }
    }

    jsonReply(res, 405, { error: 'method_not_allowed' })
  } catch (error) {
    jsonReply(res, 400, { error: error instanceof Error ? error.message : String(error) })
  }
}

function createRelay(entry, options) {
  const target = new URL(entry.origin)
  const Agent = target.protocol === 'https:' ? https.Agent : http.Agent
  const agent = new Agent({
    keepAlive: true,
    keepAliveMsecs: 30000,
    maxSockets: Math.max(8, options.warmConnections + 8),
    maxFreeSockets: Math.max(4, options.warmConnections + 4),
    timeout: Math.max(60000, options.requestTimeoutMs),
    scheduling: 'lifo',
  })
  const relay = {
    origin: target.origin,
    target,
    apiBase: entry.apiBase,
    port: entry.port,
    localOrigin: `http://127.0.0.1:${entry.port}`,
    agent,
    server: null,
    listening: false,
    listenError: null,
    warmConnections: options.warmConnections,
    stats: {
      startedAt: Date.now(),
      requests: 0,
      errors: 0,
      active: 0,
      firstByte: [],
      total: [],
      lastError: null,
      lastWarmAt: null,
      warmOk: 0,
      warmFail: 0,
    },
  }

  relay.server = http.createServer(async (req, res) => {
    const path = req.url ?? '/'
    if (path.startsWith('/__node_tune__/own-nodes') || path.startsWith('/__node_tune__/settings') || path.startsWith('/__node_tune__/subscriptions') || path === '/__node_tune__/public-refresh') {
      await handleNodeApi(req, res, options.ownNodes, options.publicNodes)
      return
    }
    if (path === STATUS_PATH || path.startsWith(`${STATUS_PATH}?`)) {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET, OPTIONS',
          'access-control-allow-headers': 'content-type',
          'access-control-allow-private-network': 'true',
        })
        res.end()
        return
      }
      let v2rayN
      if (options.getV2rayNStatus !== undefined) {
        try {
          v2rayN = await options.getV2rayNStatus()
        } catch (error) {
          v2rayN = { found: false, error: error instanceof Error ? error.message : String(error) }
        }
      }
      let publicNodes
      if (options.getPublicNodeStatus !== undefined) {
        try {
          publicNodes = options.getPublicNodeStatus()
        } catch (error) {
          publicNodes = { error: error instanceof Error ? error.message : String(error) }
        }
      }
      jsonReply(res, 200, {
        ...statusPayload([relay], {
          ...(v2rayN === undefined ? {} : { v2rayN }),
          ...(publicNodes === undefined ? {} : { publicNodes }),
        }),
        upstreams: [statusJson(relay)],
      })
      return
    }
    if (path === '/__node_tune__/health') {
      jsonReply(res, relay.listening ? 200 : 503, { ok: relay.listening, port: relay.port })
      return
    }
    forwardRequest(req, res, relay, options)
  })
  relay.server.on('error', error => {
    relay.listenError = error.message
    relay.listening = false
    log(`relay ${relay.origin} failed to listen on ${relay.port}`, error.message)
  })
  relay.server.listen(relay.port, '127.0.0.1', () => {
    relay.listening = true
    log(`relay ${relay.origin} listening at ${relay.localOrigin}`)
  })
  return relay
}

function forwardRequest(req, res, relay, options) {
  const stats = relay.stats
  const started = performance.now()
  let settled = false
  stats.requests += 1
  stats.active += 1

  const finish = () => {
    if (settled) return
    settled = true
    stats.active = Math.max(0, stats.active - 1)
    if (res.writableEnded) return
    res.end()
  }

  const fail = error => {
    const message = error instanceof Error ? error.message : String(error)
    const clientGone = message === 'client aborted' || message === 'client closed' || message === 'aborted'
    if (!clientGone) {
      stats.errors += 1
      stats.lastError = message
      if (!res.headersSent) {
        jsonReply(res, 502, { error: 'upstream_unreachable', message })
      } else if (!res.writableEnded) {
        res.destroy(error instanceof Error ? error : undefined)
      }
    }
    finish()
  }

  let upstreamRequest
  try {
    const headers = filterHeaders(req.headers)
    headers.host = relay.target.host
    const transport = relay.target.protocol === 'https:' ? https : http
    upstreamRequest = transport.request({
      protocol: relay.target.protocol,
      hostname: relay.target.hostname,
      port: relay.target.port === '' ? undefined : relay.target.port,
      method: req.method,
      path: req.url,
      headers,
      agent: relay.agent,
    })
  } catch (error) {
    fail(error)
    return
  }

  upstreamRequest.setTimeout(options.requestTimeoutMs, () => {
    upstreamRequest.destroy(new Error('upstream timeout'))
  })

  upstreamRequest.on('response', upstreamResponse => {
    const ttfb = performance.now() - started
    stats.firstByte.push(ttfb)
    if (stats.firstByte.length > 200) stats.firstByte.shift()
    res.writeHead(upstreamResponse.statusCode ?? 502, filterHeaders(upstreamResponse.headers))
    upstreamResponse.pipe(res)
    upstreamResponse.on('end', () => {
      const total = performance.now() - started
      stats.total.push(total)
      if (stats.total.length > 200) stats.total.shift()
      finish()
    })
    upstreamResponse.on('error', fail)
  })

  upstreamRequest.on('error', fail)
  req.on('aborted', () => upstreamRequest.destroy(new Error('client aborted')))
  res.on('close', () => {
    if (!res.writableEnded) upstreamRequest.destroy(new Error('client closed'))
  })
  req.pipe(upstreamRequest)
}

function warmRelay(relay, options) {
  if (!relay.listening || options.warmConnections <= 0) return
  const stats = relay.stats
  stats.lastWarmAt = Date.now()
  const path = `${relay.apiBase}/models` || '/models'
  let remaining = options.warmConnections
  const done = () => {
    remaining -= 1
    if (remaining <= 0) log(`warm ${relay.origin}: ${stats.warmOk} ok / ${stats.warmFail} failed`)
  }
  for (let index = 0; index < options.warmConnections; index += 1) {
    const transport = relay.target.protocol === 'https:' ? https : http
    const request = transport.request({
      protocol: relay.target.protocol,
      hostname: relay.target.hostname,
      port: relay.target.port === '' ? undefined : relay.target.port,
      path,
      method: 'GET',
      headers: {
        'user-agent': `dsh-node-tune/${VERSION} warmup`,
        accept: 'application/json',
        connection: 'keep-alive',
      },
      agent: relay.agent,
    }, response => {
      response.resume()
      response.on('end', () => {
        stats.warmOk += 1
        done()
      })
      response.on('error', () => {
        stats.warmFail += 1
        done()
      })
    })
    request.setTimeout(Math.min(options.requestTimeoutMs, 30000), () => request.destroy(new Error('warm timeout')))
    request.on('error', () => {
      stats.warmFail += 1
      done()
    })
    request.end()
  }
}

function installFetchHook(relays) {
  const originalFetch = globalThis.fetch
  if (typeof originalFetch !== 'function') return () => {}
  const hook = function dshNodeTuneFetch(input, init) {
    try {
      const rawUrl = typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.href
          : input !== null && typeof input === 'object' && typeof input.url === 'string'
            ? input.url
            : undefined
      if (rawUrl !== undefined) {
        for (const relay of relays) {
          if (!relay.listening) continue
          if (rawUrl === relay.origin || rawUrl.startsWith(`${relay.origin}/`)) {
            const rewritten = `${relay.localOrigin}${rawUrl.slice(relay.origin.length)}`
            if (input instanceof Request) {
              input = new Request(rewritten, input)
            } else {
              input = rewritten
            }
            break
          }
        }
      }
    } catch (error) {
      log('fetch rewrite skipped', error instanceof Error ? error.message : String(error))
    }
    return originalFetch.call(this, input, init)
  }
  globalThis.fetch = hook
  return () => {
    if (globalThis.fetch === hook) globalThis.fetch = originalFetch
  }
}

function probeOnce(url, timeoutMs) {
  return new Promise(resolve => {
    let settled = false
    const started = performance.now()
    const marks = { dnsMs: null, tcpMs: null, tlsMs: null, ttfbMs: null, totalMs: null }
    let target
    try {
      target = new URL(url)
    } catch (error) {
      resolve({ error: `invalid_url: ${error.message}` })
      return
    }
    const finish = extra => {
      if (settled) return
      settled = true
      resolve({ url, ...marks, ...extra })
    }
    const transport = target.protocol === 'https:' ? https : http
    if (target.protocol !== 'http:' && target.protocol !== 'https:') {
      resolve({ url, error: 'only http(s) is supported' })
      return
    }
    let request
    try {
      request = transport.request({
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port === '' ? undefined : target.port,
        path: `${target.pathname}${target.search}`,
        method: 'GET',
        agent: false,
        headers: { 'user-agent': `dsh-node-tune/${VERSION} probe`, accept: 'application/json' },
      }, response => {
        marks.ttfbMs = round(performance.now() - started)
        response.resume()
        response.on('end', () => {
          marks.totalMs = round(performance.now() - started)
          finish({ statusCode: response.statusCode ?? null, remoteAddress: response.socket?.remoteAddress ?? null })
        })
        response.on('error', error => finish({ error: error.message }))
      })
    } catch (error) {
      resolve({ url, error: error.message })
      return
    }
    request.setTimeout(timeoutMs, () => request.destroy(new Error('probe timeout')))
    request.on('socket', socket => {
      socket.once('lookup', () => { marks.dnsMs = round(performance.now() - started) })
      socket.once('connect', () => { marks.tcpMs = round(performance.now() - started) })
      socket.once('secureConnect', () => { marks.tlsMs = round(performance.now() - started) })
    })
    request.on('error', error => finish({ error: error.message }))
    request.end()
  })
}

async function probe(url, samples, timeoutMs) {
  const results = []
  for (let index = 0; index < samples; index += 1) {
    results.push(await probeOnce(url, timeoutMs))
  }
  const successful = results.filter(result => result.error === undefined)
  const pick = key => successful.map(result => result[key]).filter(Number.isFinite)
  const ttfb = summarize(pick('ttfbMs'))
  const tcp = summarize(pick('tcpMs'))
  const tls = summarize(pick('tlsMs'))
  const dns = summarize(pick('dnsMs'))
  const total = summarize(pick('totalMs'))
  const jitterValues = []
  for (let index = 1; index < successful.length; index += 1) {
    if (Number.isFinite(successful[index].ttfbMs) && Number.isFinite(successful[index - 1].ttfbMs)) {
      jitterValues.push(Math.abs(successful[index].ttfbMs - successful[index - 1].ttfbMs))
    }
  }
  return {
    target: url,
    samples: results,
    summary: {
      attempts: results.length,
      success: successful.length,
      lossRatePct: round(((results.length - successful.length) / Math.max(1, results.length)) * 100),
      dns,
      tcp,
      tls,
      ttfb,
      total,
      jitterMs: average(jitterValues),
    },
  }
}

function verdictFor(summary) {
  const tcp = summary.tcp?.p50Ms
  const tls = summary.tls?.p50Ms
  const ttfb = summary.ttfb?.p50Ms
  const jitter = summary.jitterMs
  const parts = []
  if (tcp !== null && tcp !== undefined) {
    if (tcp > 260) parts.push('物理 RTT 偏高，优先考虑香港/新加坡中转或更近的入口')
    else if (tcp > 180) parts.push('物理 RTT 属于中美直连正常范围，优化重点应放在握手复用')
    else parts.push('TCP RTT 良好')
  }
  if (tls !== null && tls !== undefined) {
    if (tls > 700) parts.push('TLS 握手明显偏慢，存在丢包/重传或服务端握手排队')
    else if (tls > 450) parts.push('TLS 握手可被连接预热掩盖')
    else parts.push('TLS 握手正常')
  }
  if (jitter !== null && jitter !== undefined && jitter > 120) parts.push('抖动较大，建议服务端启用 BBR+fq 并检查线路丢包')
  if (ttfb !== null && ttfb !== undefined && ttfb > 1200) parts.push('首字节超过 1.2s，预热收益最大')
  return parts.length > 0 ? parts.join('；') : '网络指标正常'
}

function makeTextTool(definition) {
  return {
    name: definition.name,
    description: definition.description,
    parameters: definition.parameters,
    output: {
      schema: definition.outputSchema,
      render: (_args, value) => [{ type: 'text', text: definition.render(value) }],
    },
    async execute(args, exec) {
      return definition.execute(args, exec)
    },
  }
}

function statusText(payload) {
  const lines = [`Node Turbo v${payload.version}`, `时间: ${payload.now}`]
  for (const upstream of payload.upstreams) {
    lines.push(
      `- ${upstream.origin} → ${upstream.localUrl} ${upstream.listening ? 'online' : `offline (${upstream.listenError ?? 'unknown'})`}`,
      `  热连接: ${upstream.freeSockets}/${upstream.warmConnections} free, ${upstream.activeSockets} active; 请求: ${upstream.requests}; 错误: ${upstream.errors}`,
      `  首字节: p50 ${upstream.firstByte.p50Ms ?? '-'}ms / p95 ${upstream.firstByte.p95Ms ?? '-'}ms; 总耗时 p50 ${upstream.total.p50Ms ?? '-'}ms`,
    )
  }
  const v2rayN = payload.v2rayN
  if (v2rayN !== undefined && v2rayN !== null) {
    if (v2rayN.found === false) {
      lines.push(`- v2rayN: not found (${v2rayN.error ?? 'unknown'})`)
    } else if (v2rayN.active !== null && v2rayN.active !== undefined) {
      lines.push(`- v2rayN: ${v2rayN.active.remarks ?? '(unknown)'} | ${v2rayN.active.address ?? '-'}:${v2rayN.active.port ?? '-'} | sockopt ${v2rayN.optimized ? 'on' : 'off'} | profiles ${v2rayN.profileCount ?? '-'}`)
    }
  }
  const publicNodes = payload.publicNodes
  if (publicNodes !== undefined && publicNodes !== null) {
    const best = publicNodes.best
    lines.push(`- 公开节点自动更新: ${publicNodes.auto ? 'on' : 'off'} | 最近刷新: ${publicNodes.lastRefresh ?? '-'} | 缓存: ${publicNodes.cachedCount ?? 0}`)
    if (best !== null && best !== undefined) {
      lines.push(`  最快: ${best.remark} | ${best.protocol} ${best.address}:${best.port} | TCP ${best.tcpMs ?? '-'}ms | TLS ${best.tlsMs ?? '-'}ms`)
    }
  }
  return lines.join('\n')
}

function probeText(result) {
  const s = result.summary
  const lines = [
    `目标: ${result.target}`,
    `样本: ${s.success}/${s.attempts} 成功, 失败率 ${s.lossRatePct}%`,
    `DNS p50 ${s.dns.p50Ms ?? '-'}ms | TCP p50 ${s.tcp.p50Ms ?? '-'}ms | TLS p50 ${s.tls.p50Ms ?? '-'}ms`,
    `TTFB p50 ${s.ttfb.p50Ms ?? '-'}ms / p95 ${s.ttfb.p95Ms ?? '-'}ms | 总耗时 p50 ${s.total.p50Ms ?? '-'}ms | 抖动 ${s.jitterMs ?? '-'}ms`,
    `判断: ${verdictFor(s)}`,
  ]
  return lines.join('\n')
}

export const inject = ['tools']

export function apply(ctx, rawConfig) {
  const config = normalizeConfig(rawConfig)
  const relays = []
  const v2rayN = createV2rayNService(config.v2rayN)
  const publicNodes = createPublicNodeService(config.publicNodes)
  const ownNodes = createOwnNodeService(config.ownNodes)
  let stopFetchHook = () => {}
  let timer = null

  ctx.effect(() => {
    publicNodes.startAuto()
    ownNodes.startAuto()
    return () => {
      publicNodes.stopAuto()
      ownNodes.stopAuto()
    }
  })

  for (const definition of v2rayNTools(v2rayN)) {
    ctx.effect(() => ctx.tools.register(definition))
  }
  if (config.publicNodes.enabled !== false) {
    for (const definition of publicNodeTools(publicNodes)) {
      ctx.effect(() => ctx.tools.register(definition))
    }
  }

  ctx.effect(() => ctx.tools.register(makeTextTool({
    name: 'own_nodes_list',
    description: 'List nodes imported by the user from the Node Turbo settings page. Credentials are not included.',
    parameters: { type: 'object', additionalProperties: false, properties: {} },
    outputSchema: { type: 'object', additionalProperties: true, properties: { count: { type: 'integer' }, nodes: { type: 'array', items: { type: 'object', additionalProperties: true } } } },
    async execute() {
      return ownNodes.list()
    },
    render: value => [`我的节点: ${value.count} 个`, `文件: ${value.file}`, ...value.nodes.slice(0, 20).map((node, index) => `${index + 1}. ${node.remark} | ${node.protocol} ${node.address}:${node.port}`)].join('\n'),
  })))

  ctx.effect(() => ctx.tools.register(makeTextTool({
    name: 'own_nodes_import',
    description: 'Import user-owned v2ray nodes from one or more vmess/vless/trojan/ss links or a Base64 subscription.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string', description: 'v2ray link text or Base64 subscription.' },
      },
      required: ['text'],
    },
    outputSchema: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, imported: { type: 'integer' }, total: { type: 'integer' } } },
    async execute(args) {
      return ownNodes.importText(String(args.text ?? ''))
    },
    render: value => value.ok === false
      ? `导入失败：${value.error}`
      : [`导入 ${value.imported} 条，新增 ${value.added} 条，总计 ${value.total} 条`, ...value.nodes.slice(0, 10).map((node, index) => `${index + 1}. ${node.remark} | ${node.protocol} ${node.address}:${node.port}`)].join('\n'),
  })))

  ctx.effect(() => ctx.tools.register(makeTextTool({
    name: 'own_nodes_probe',
    description: 'Probe user-imported nodes and rank them by TCP/TLS handshake latency.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        samples: { type: 'integer', description: 'Samples per node, 1-3. Defaults to 1.' },
        timeoutMs: { type: 'integer', description: 'Per-sample timeout, 500-10000 ms. Defaults to 2500.' },
      },
    },
    outputSchema: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, results: { type: 'array', items: { type: 'object', additionalProperties: true } } } },
    async execute(args) {
      return ownNodes.probe(Number(args.samples ?? 1), Number(args.timeoutMs ?? 2500))
    },
    render: value => value.ok === false
      ? `探测失败：${value.error}`
      : [`我的节点探测: ${value.count} 个`, ...value.results.slice(0, 20).map((node, index) => `${index + 1}. ${node.remark} | ${node.protocol} ${node.address}:${node.port} | TCP ${node.tcpMs ?? '-'}ms | TLS ${node.tlsMs ?? '-'}ms${node.error ? ` | ${node.error}` : ''}`)].join('\n'),
  })))

  ctx.effect(() => ctx.tools.register(makeTextTool({
    name: 'own_nodes_best',
    description: 'Return the fastest node from the last own-node probe.',
    parameters: { type: 'object', additionalProperties: false, properties: {} },
    outputSchema: { type: 'object', additionalProperties: true, properties: { best: { type: 'object', additionalProperties: true } } },
    async execute() {
      return { best: ownNodes.best() }
    },
    render: value => value.best === null || value.best === undefined
      ? '暂无结果；先运行 own_nodes_probe'
      : `最快我的节点: ${value.best.remark} | ${value.best.protocol} ${value.best.address}:${value.best.port} | TCP ${value.best.tcpMs ?? '-'}ms | TLS ${value.best.tlsMs ?? '-'}ms`,
  })))

  ctx.effect(() => {
    if (!config.enabled) {
      log('disabled by config')
      return () => {}
    }
    for (const entry of config.upstreams) {
      relays.push(createRelay(entry, {
        ...config,
        getV2rayNStatus: () => v2rayN.status(),
        getPublicNodeStatus: () => publicNodes.status(),
        ownNodes,
        publicNodes,
      }))
    }
    if (config.interceptFetch) stopFetchHook = installFetchHook(relays)
    const warmAll = () => {
      for (const relay of relays) warmRelay(relay, config)
    }
    const bootTimer = setTimeout(warmAll, 800)
    bootTimer.unref?.()
    timer = setInterval(warmAll, config.warmIntervalMs)
    timer.unref?.()
    return () => {
      if (timer !== null) clearInterval(timer)
      clearTimeout(bootTimer)
      stopFetchHook()
      for (const relay of relays) {
        try { relay.server.close() } catch {}
        relay.agent.destroy()
      }
      relays.length = 0
    }
  })

  ctx.effect(() => ctx.tools.register(makeTextTool({
    name: 'node_tune_status',
    description: 'Show the local Node Turbo relay, warm-socket pool, and upstream latency statistics.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
    outputSchema: {
      type: 'object',
      additionalProperties: true,
      properties: {
        ok: { type: 'boolean' },
        plugin: { type: 'string' },
        version: { type: 'string' },
        now: { type: 'string' },
        upstreams: { type: 'array', items: { type: 'object', additionalProperties: true } },
      },
    },
    async execute() {
      return statusPayload(relays, {
        v2rayN: await v2rayN.status(),
        publicNodes: publicNodes.status(),
        ownNodes: ownNodes.list(),
        subscriptions: ownNodes.listSubscriptions(),
      })
    },
    render: statusText,
  })))

  ctx.effect(() => ctx.tools.register(makeTextTool({
    name: 'node_tune_probe',
    description: 'Measure DNS, TCP, TLS, TTFB, jitter, and loss for an HTTP(S) model endpoint. Use it before and after enabling the relay.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        url: { type: 'string', description: 'Endpoint URL to probe. Defaults to the first configured upstream /v1/models.' },
        samples: { type: 'integer', description: 'Number of fresh-connection samples, 1-20. Defaults to 5.' },
        timeoutMs: { type: 'integer', description: 'Per-sample timeout in milliseconds, 1000-30000. Defaults to 8000.' },
      },
    },
    outputSchema: {
      type: 'object',
      additionalProperties: true,
      properties: {
        target: { type: 'string' },
        samples: { type: 'array', items: { type: 'object', additionalProperties: true } },
        summary: { type: 'object', additionalProperties: true },
      },
    },
    async execute(args, exec) {
      const first = relays[0]
      const defaultPath = `${first?.apiBase ?? '/v1'}/models`
      const target = typeof args.url === 'string' && args.url.trim() !== ''
        ? args.url.trim()
        : `${first?.origin ?? 'https://api.example.com'}${defaultPath}`
      const samples = asPositiveInteger(args.samples, 5, 1, 20)
      const timeoutMs = asPositiveInteger(args.timeoutMs, 8000, 1000, 30000)
      return probe(target, samples, timeoutMs)
    },
    render: probeText,
  })))

  ctx.effect(() => ctx.tools.register(makeTextTool({
    name: 'node_tune_advice',
    description: 'Explain the current endpoint bottlenecks and list local relay and server-side tuning actions.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        url: { type: 'string', description: 'Optional endpoint to probe first.' },
        samples: { type: 'integer', description: 'Probe samples, 1-10. Defaults to 3 when url is supplied.' },
      },
    },
    outputSchema: {
      type: 'object',
      additionalProperties: true,
      properties: {
        summary: { type: 'object', additionalProperties: true },
        recommendations: { type: 'array', items: { type: 'string' } },
        serverScript: { type: 'string' },
      },
    },
    async execute(args, exec) {
      const first = relays[0]
      const target = typeof args.url === 'string' && args.url.trim() !== ''
        ? args.url.trim()
        : `${first?.origin ?? 'https://api.example.com'}${first?.apiBase ?? '/v1'}/models`
      const samples = asPositiveInteger(args.samples, 3, 1, 10)
      const result = await probe(target, samples, 8000)
      const recommendations = [
        '让 Node Turbo 保持 4 条热连接：DSH 的模型请求会命中本地回环，跳过一次中美 TLS 握手（通常省 0.5–2 秒首字节）。',
        '如果 p95 抖动大于 120ms：在美国服务器上启用 BBR+fq，并确认没有中间设备限速/丢包。',
        '如果 TCP p50 长期高于 260ms：优先换香港/新加坡中转入口，或让服务商提供 CN2 GIA / IEPL 线路；仅在客户端调参无法消除物理 RTT。',
        '服务端启用 TLS 1.3、session tickets、OCSP stapling 和 HTTP/2；反向代理对 SSE 关闭 buffering。',
        'DSH 侧保持流式输出、限制 maxTokens，并避免每轮重建超长上下文；这些减少的是生成时间，不是网络握手时间。',
      ]
      const v2 = await v2rayN.status()
      if (v2.found === true && v2.active !== null && v2.active !== undefined) {
        recommendations.push(`本机 v2rayN 当前是 ${v2.active.remarks}；如果目标是美国节点，先运行 v2rayn_probe(scope='us')，再用 v2rayn_switch(indexId=...) 切换并重启 v2rayN。`)
      }
      return {
        summary: result.summary,
        recommendations,
        serverScript: 'scripts/tune-us-server.sh',
      }
    },
    render: value => {
      const summary = value.summary
      const lines = [
        `TTFB p50 ${summary.ttfb?.p50Ms ?? '-'}ms / p95 ${summary.ttfb?.p95Ms ?? '-'}ms | TCP p50 ${summary.tcp?.p50Ms ?? '-'}ms | TLS p50 ${summary.tls?.p50Ms ?? '-'}ms`,
        '建议:',
        ...value.recommendations.map((item, index) => `${index + 1}. ${item}`),
        `服务端脚本: ${value.serverScript}`,
      ]
      return lines.join('\n')
    },
  })))

  log(`loaded v${VERSION}`, { upstreams: config.upstreams, interceptFetch: config.interceptFetch })
}
