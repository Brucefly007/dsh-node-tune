/**
 * Public node finder.
 *
 * Fetches public, GitHub-hosted v2ray/Clash-style feeds, parses common
 * vmess/vless/trojan/shadowsocks links, deduplicates them, and probes
 * TCP/TLS reachability. It does not change the user's existing VPN client.
 *
 * Public nodes are untrusted shared infrastructure: use them for reachability
 * tests or disposable browsing, not for credentials or private data.
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import net from 'node:net'
import tls from 'node:tls'
import crypto from 'node:crypto'
import { performance } from 'node:perf_hooks'

const DEFAULT_SOURCES = [
  {
    id: 'top100',
    label: '0xRadikal Free-v2ray-Configs · top100',
    url: 'https://gh-proxy.com/https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt',
    fallback: ['https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt'],
  },
  {
    id: 'eternity',
    label: 'MahdiBland V2RayAggregator · Eternity',
    url: 'https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/Eternity',
    fallback: ['https://gh-proxy.com/https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity'],
  },
  {
    id: 'pawdroid',
    label: 'pawdroid Free-servers · sub',
    url: 'https://cdn.jsdelivr.net/gh/pawdroid/Free-servers@main/sub',
    fallback: ['https://gh-proxy.com/https://raw.githubusercontent.com/pawdroid/Free-servers/main/sub'],
  },
  {
    id: 'ermaozi',
    label: 'ermaozi get_subscribe · v2ray',
    url: 'https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/v2ray.txt',
    fallback: ['https://gh-proxy.com/https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt'],
  },
  {
    id: 'au1rxx',
    label: 'Au1rxx free-vpn-subscriptions · clash',
    url: 'https://gh-proxy.com/https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml',
    fallback: ['https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/clash.yaml'],
  },
]

const MAX_SOURCE_BYTES = 8 * 1024 * 1024

function round(value) {
  return Number.isFinite(value) ? Math.round(value * 10) / 10 : null
}

function decodeBase64(value) {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  return Buffer.from(padded, 'base64').toString('utf8')
}

function normalizeRemark(value) {
  try {
    return decodeURIComponent(String(value ?? '').replace(/^#/, '')).replace(/\s+/g, ' ').trim()
  } catch {
    return String(value ?? '').replace(/^#/, '').trim()
  }
}

function countryOf(remark) {
  if (/🇺🇸|美国|united states|(?:^|[^a-z])us(?:[^a-z]|$)/i.test(remark)) return 'US'
  if (/🇯🇵|日本|(?:^|[^a-z])jp(?:[^a-z]|$)|japan/i.test(remark)) return 'JP'
  if (/🇸🇬|新加坡|(?:^|[^a-z])sg(?:[^a-z]|$)|singapore/i.test(remark)) return 'SG'
  if (/🇭🇰|香港|(?:^|[^a-z])hk(?:[^a-z]|$)|hong kong/i.test(remark)) return 'HK'
  if (/🇹🇼|台湾|(?:^|[^a-z])tw(?:[^a-z]|$)|taiwan/i.test(remark)) return 'TW'
  return '??'
}

function makeId(protocol, address, port, identity, remark) {
  return crypto.createHash('sha1').update(`${protocol}|${address}|${port}|${identity}|${remark}`).digest('hex').slice(0, 16)
}

function parseVmess(uri, source) {
  const payload = uri.slice('vmess://'.length).trim()
  let data
  try {
    data = JSON.parse(decodeBase64(payload))
  } catch {
    return null
  }
  const address = String(data.add ?? '').trim()
  const port = Number(data.port)
  if (address === '' || !Number.isFinite(port)) return null
  const remark = normalizeRemark(data.ps ?? data.name ?? '')
  const network = String(data.net ?? 'tcp')
  const security = String(data.tls ?? '').toLowerCase() === 'tls' ? 'tls' : 'none'
  const identity = String(data.id ?? '')
  return {
    id: makeId('vmess', address, port, identity, remark),
    protocol: 'vmess',
    address,
    port,
    remark,
    country: countryOf(remark),
    network,
    security,
    sni: String(data.sni ?? data.host ?? ''),
    host: String(data.host ?? ''),
    path: String(data.path ?? '/'),
    uuid: identity,
    alterId: Number(data.aid ?? 0),
    cipher: String(data.scy ?? 'auto'),
    fingerprint: String(data.fp ?? ''),
    alpn: String(data.alpn ?? ''),
    raw: uri,
    source: source.id,
    supported: true,
  }
}

function parseVless(uri, source) {
  let url
  try {
    url = new URL(uri)
  } catch {
    return null
  }
  const address = url.hostname
  const port = Number(url.port || 443)
  if (address === '' || !Number.isFinite(port)) return null
  const query = url.searchParams
  const remark = normalizeRemark(url.hash)
  const security = String(query.get('security') ?? 'none').toLowerCase()
  const network = String(query.get('type') ?? 'tcp')
  const identity = decodeURIComponent(url.username || '')
  return {
    id: makeId('vless', address, port, identity, remark),
    protocol: 'vless',
    address,
    port,
    remark,
    country: countryOf(remark),
    network,
    security,
    sni: String(query.get('sni') ?? query.get('serverName') ?? ''),
    host: String(query.get('host') ?? ''),
    path: String(query.get('path') ?? '/'),
    uuid: identity,
    flow: String(query.get('flow') ?? ''),
    fingerprint: String(query.get('fp') ?? ''),
    publicKey: String(query.get('pbk') ?? ''),
    shortId: String(query.get('sid') ?? ''),
    spiderX: String(query.get('spx') ?? ''),
    allowInsecure: String(query.get('insecure') ?? '0') === '1',
    alpn: String(query.get('alpn') ?? ''),
    raw: uri,
    source: source.id,
    supported: true,
  }
}

function parseTrojan(uri, source) {
  let url
  try {
    url = new URL(uri)
  } catch {
    return null
  }
  const address = url.hostname
  const port = Number(url.port || 443)
  if (address === '' || !Number.isFinite(port)) return null
  const query = url.searchParams
  const remark = normalizeRemark(url.hash)
  return {
    id: makeId('trojan', address, port, decodeURIComponent(url.username || ''), remark),
    protocol: 'trojan',
    address,
    port,
    remark,
    country: countryOf(remark),
    network: String(query.get('type') ?? 'tcp'),
    security: 'tls',
    sni: String(query.get('sni') ?? ''),
    host: String(query.get('host') ?? ''),
    path: String(query.get('path') ?? '/'),
    password: decodeURIComponent(url.username || ''),
    fingerprint: String(query.get('fp') ?? ''),
    allowInsecure: String(query.get('insecure') ?? '0') === '1',
    raw: uri,
    source: source.id,
    supported: true,
  }
}

function parseShadowsocks(uri, source) {
  let body = uri.slice('ss://'.length).trim()
  const hashIndex = body.indexOf('#')
  const remark = hashIndex === -1 ? '' : normalizeRemark(body.slice(hashIndex + 1))
  if (hashIndex !== -1) body = body.slice(0, hashIndex)
  let auth = ''
  let hostPort = ''
  const at = body.lastIndexOf('@')
  if (at !== -1) {
    auth = body.slice(0, at)
    hostPort = body.slice(at + 1)
    try {
      const decoded = decodeBase64(auth)
      if (decoded.includes(':')) auth = decoded
    } catch {}
  } else {
    try {
      const decoded = decodeBase64(body)
      const decodedAt = decoded.lastIndexOf('@')
      if (decodedAt !== -1) {
        auth = decoded.slice(0, decodedAt)
        hostPort = decoded.slice(decodedAt + 1)
      }
    } catch {}
  }
  if (auth === '' || hostPort === '') return null
  const separator = auth.indexOf(':')
  if (separator === -1) return null
  const method = auth.slice(0, separator)
  const password = auth.slice(separator + 1)
  const hostSeparator = hostPort.lastIndexOf(':')
  if (hostSeparator === -1) return null
  const address = hostPort.slice(0, hostSeparator).replace(/^\[|\]$/g, '')
  const port = Number(hostPort.slice(hostSeparator + 1))
  if (address === '' || !Number.isFinite(port)) return null
  return {
    id: makeId('ss', address, port, `${method}:${password}`, remark),
    protocol: 'ss',
    address,
    port,
    remark,
    country: countryOf(remark),
    network: 'tcp',
    security: 'none',
    method,
    password,
    raw: uri,
    source: source.id,
    supported: true,
  }
}

function parseHysteria2(uri, source) {
  let url
  try {
    url = new URL(uri)
  } catch {
    return null
  }
  const address = url.hostname
  const port = Number(url.port || 443)
  if (address === '' || !Number.isFinite(port)) return null
  const remark = normalizeRemark(url.hash)
  return {
    id: makeId('hysteria2', address, port, decodeURIComponent(url.username || ''), remark),
    protocol: 'hysteria2',
    address,
    port,
    remark,
    country: countryOf(remark),
    network: 'udp',
    security: 'tls',
    sni: String(url.searchParams.get('sni') ?? ''),
    raw: uri,
    source: source.id,
    supported: false,
  }
}

function cleanYamlValue(value) {
  let result = String(value ?? '').trim()
  if ((result.startsWith('"') && result.endsWith('"')) || (result.startsWith("'") && result.endsWith("'"))) {
    result = result.slice(1, -1)
  }
  return result
}

function parseClashYaml(text, source) {
  const items = []
  let current = null
  let section = null
  const flush = () => {
    if (current !== null && current.type !== undefined && current.server !== undefined && current.port !== undefined) {
      items.push(current)
    }
    current = null
    section = null
  }
  for (const line of String(text).split(/\r?\n/)) {
    const trimmed = line.trim()
    if (trimmed === '' || trimmed.startsWith('#')) continue
    if (trimmed.startsWith('- ')) {
      flush()
      current = {}
      const match = /^-\s+([A-Za-z0-9_-]+):\s*(.*)$/.exec(trimmed)
      if (match !== null) current[match[1]] = cleanYamlValue(match[2])
      continue
    }
    if (current === null) continue
    const match = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(trimmed)
    if (match === null) continue
    const key = match[1]
    const value = cleanYamlValue(match[2])
    if (key === 'reality-opts' || key === 'ws-opts' || key === 'grpc-opts' || key === 'headers') {
      section = key
      current[key] = {}
      continue
    }
    if (section === 'reality-opts') {
      current.reality = current.reality ?? {}
      current.reality[key] = value
      continue
    }
    if (section === 'ws-opts') {
      current.ws = current.ws ?? {}
      if (key === 'headers') {
        current.ws.headers = current.ws.headers ?? {}
        continue
      }
      if (current.ws.headers !== undefined && key === 'Host') {
        current.ws.headers.host = value
        continue
      }
      current.ws[key] = value
      continue
    }
    if (section === 'headers') {
      if (key === 'Host') {
        current.ws = current.ws ?? {}
        current.ws.host = value
      }
      continue
    }
    if (section === 'grpc-opts') {
      current.grpc = current.grpc ?? {}
      current.grpc[key] = value
      continue
    }
    current[key] = value
    section = null
  }
  flush()
  return items.map(item => {
    const type = String(item.type ?? '').toLowerCase()
    const address = String(item.server ?? '').trim()
    const port = Number(item.port)
    if (address === '' || !Number.isFinite(port)) return null
    const remark = normalizeRemark(item.name ?? '')
    const security = item.reality !== undefined ? 'reality' : item.tls === 'true' ? 'tls' : 'none'
    const network = String(item.network ?? 'tcp').toLowerCase()
    const sni = String(item.servername ?? item.sni ?? '').trim()
    const host = String(item.ws?.headers?.host ?? item.ws?.host ?? '').trim()
    const pathValue = String(item.ws?.path ?? item.grpc?.['grpc-service-name'] ?? '/')
    if (type === 'vless') {
      const uuid = String(item.uuid ?? '')
      const node = {
        id: makeId('vless', address, port, uuid, remark),
        protocol: 'vless',
        address,
        port,
        remark,
        country: countryOf(remark),
        network: network === 'raw' ? 'tcp' : network,
        security,
        sni,
        host,
        path: pathValue,
        uuid,
        flow: String(item.flow ?? ''),
        fingerprint: String(item['client-fingerprint'] ?? ''),
        publicKey: String(item.reality?.['public-key'] ?? ''),
        shortId: String(item.reality?.['short-id'] ?? ''),
        allowInsecure: item['skip-cert-verify'] === 'true',
        source: source.id,
        supported: true,
      }
      node.raw = `vless://${encodeURIComponent(uuid)}@${address}:${port}?security=${security}&type=${node.network}${sni ? `&sni=${encodeURIComponent(sni)}` : ''}${node.flow ? `&flow=${encodeURIComponent(node.flow)}` : ''}${node.publicKey ? `&pbk=${encodeURIComponent(node.publicKey)}` : ''}${node.shortId ? `&sid=${encodeURIComponent(node.shortId)}` : ''}#${encodeURIComponent(remark)}`
      return node
    }
    if (type === 'vmess') {
      const uuid = String(item.uuid ?? '')
      const node = {
        id: makeId('vmess', address, port, uuid, remark),
        protocol: 'vmess',
        address,
        port,
        remark,
        country: countryOf(remark),
        network,
        security,
        sni,
        host,
        path: pathValue,
        uuid,
        alterId: Number(item.alterId ?? item['alter-id'] ?? 0),
        cipher: String(item.cipher ?? 'auto'),
        allowInsecure: item['skip-cert-verify'] === 'true',
        source: source.id,
        supported: true,
      }
      node.raw = `vmess://${Buffer.from(JSON.stringify({
        v: '2', ps: remark, add: address, port: String(port), id: uuid,
        aid: String(node.alterId), scy: node.cipher, net: network, type: 'none',
        host, path: node.path, tls: security === 'tls' ? 'tls' : '', sni,
      })).toString('base64')}`
      return node
    }
    if (type === 'ss') {
      const method = String(item.cipher ?? '')
      const password = String(item.password ?? '')
      const node = {
        id: makeId('ss', address, port, `${method}:${password}`, remark),
        protocol: 'ss',
        address,
        port,
        remark,
        country: countryOf(remark),
        network: 'tcp',
        security: 'none',
        method,
        password,
        source: source.id,
        supported: true,
      }
      node.raw = `ss://${Buffer.from(`${method}:${password}`).toString('base64')}@${address}:${port}#${encodeURIComponent(remark)}`
      return node
    }
    if (type === 'trojan') {
      const password = String(item.password ?? '')
      const node = {
        id: makeId('trojan', address, port, password, remark),
        protocol: 'trojan',
        address,
        port,
        remark,
        country: countryOf(remark),
        network,
        security: 'tls',
        sni,
        host,
        path: pathValue,
        password,
        source: source.id,
        supported: true,
      }
      node.raw = `trojan://${encodeURIComponent(password)}@${address}:${port}?security=tls&type=${network}${sni ? `&sni=${encodeURIComponent(sni)}` : ''}#${encodeURIComponent(remark)}`
      return node
    }
    return null
  }).filter(Boolean)
}

function parseUri(uri, source) {
  if (uri.startsWith('vmess://')) return parseVmess(uri, source)
  if (uri.startsWith('vless://')) return parseVless(uri, source)
  if (uri.startsWith('trojan://')) return parseTrojan(uri, source)
  if (uri.startsWith('ss://')) return parseShadowsocks(uri, source)
  if (uri.startsWith('hysteria2://') || uri.startsWith('hy2://')) return parseHysteria2(uri, source)
  return null
}

function parseBody(text, source) {
  let body = String(text ?? '').replace(/^\uFEFF/, '').trim()
  if (/^\s*proxies:/m.test(body)) return parseClashYaml(body, source)
  if (!body.includes('://')) {
    try {
      const decoded = decodeBase64(body)
      if (decoded.includes('://')) body = decoded
    } catch {}
  }
  const nodes = []
  for (const line of body.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (trimmed === '' || trimmed.startsWith('#')) continue
    const node = parseUri(trimmed, source)
    if (node !== null) nodes.push(node)
  }
  return nodes
}

async function fetchText(url, timeoutMs) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(new Error('source timeout')), timeoutMs)
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: { 'user-agent': 'dsh-node-tune-public/1.2', accept: 'text/plain,*/*' },
    })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const length = Number(response.headers.get('content-length') ?? 0)
    if (Number.isFinite(length) && length > MAX_SOURCE_BYTES) throw new Error(`source too large: ${length}`)
    const text = await response.text()
    if (text.length > MAX_SOURCE_BYTES) throw new Error(`source too large: ${text.length}`)
    return text
  } finally {
    clearTimeout(timer)
  }
}

async function loadSource(source, timeoutMs) {
  const urls = [source.url, ...(source.fallback ?? [])].filter(Boolean)
  const errors = []
  for (const url of urls) {
    try {
      const text = await fetchText(url, timeoutMs)
      const nodes = parseBody(text, source)
      return { source, url, nodes, error: null }
    } catch (error) {
      errors.push(`${url}: ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  return { source, url: null, nodes: [], error: errors.join(' | ') }
}

function measureTcp(node, timeoutMs) {
  return new Promise(resolve => {
    const started = performance.now()
    const socket = net.connect({ host: node.address, port: node.port })
    let settled = false
    const finish = error => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(error === undefined ? round(performance.now() - started) : null)
    }
    socket.setTimeout(timeoutMs, () => finish('tcp timeout'))
    socket.once('connect', () => finish())
    socket.once('error', () => finish('tcp error'))
  })
}

function measureTls(node, timeoutMs) {
  return new Promise(resolve => {
    const started = performance.now()
    const socket = tls.connect({
      host: node.address,
      port: node.port,
      servername: node.sni || node.host || node.address,
      rejectUnauthorized: false,
    })
    let settled = false
    const finish = error => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(error === undefined ? round(performance.now() - started) : null)
    }
    socket.setTimeout(timeoutMs, () => finish('tls timeout'))
    socket.once('secureConnect', () => finish())
    socket.once('error', () => finish('tls error'))
  })
}

async function measureNode(node, samples, timeoutMs) {
  const tcp = []
  const tlsValues = []
  for (let index = 0; index < samples; index += 1) {
    const tcpMs = await measureTcp(node, timeoutMs)
    if (tcpMs !== null) tcp.push(tcpMs)
    if (node.security === 'tls' || node.security === 'reality') {
      const tlsMs = await measureTls(node, timeoutMs)
      if (tlsMs !== null) tlsValues.push(tlsMs)
    }
  }
  const median = values => {
    const sorted = [...values].sort((a, b) => a - b)
    return sorted.length === 0 ? null : sorted[Math.floor((sorted.length - 1) / 2)]
  }
  const tcpMs = median(tcp)
  const tlsMs = median(tlsValues)
  const needsTls = node.security === 'tls' || node.security === 'reality'
  const error = tcp.length === 0 ? 'tcp failed' : needsTls && tlsValues.length === 0 ? 'tls failed' : null
  return { ...node, tcpMs, tlsMs, scoreMs: error === null ? tlsMs ?? tcpMs : null, error }
}

function isIpLiteral(value) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(String(value ?? '')) || String(value ?? '').includes(':')
}

function rankingScore(node) {
  if (node.error !== null && node.error !== undefined) return Number.POSITIVE_INFINITY
  const base = node.scoreMs ?? Number.POSITIVE_INFINITY
  const needsSni = node.security === 'tls' || node.security === 'reality'
  return needsSni && (node.sni === undefined || node.sni === '' || isIpLiteral(node.sni)) ? base + 1000 : base
}

async function probeNodes(nodes, samples, timeoutMs, maxNodes) {
  const queue = [...nodes.slice(0, maxNodes)]
  const output = []
  const workers = Array.from({ length: Math.min(10, queue.length) }, async () => {
    while (queue.length > 0) {
      const node = queue.shift()
      output.push(await measureNode(node, samples, timeoutMs))
    }
  })
  await Promise.all(workers)
  return output.sort((a, b) => rankingScore(a) - rankingScore(b))
}

function streamSettingsFor(node) {
  const stream = {
    network: node.network || 'tcp',
    security: node.security === 'reality' ? 'reality' : node.security === 'tls' ? 'tls' : 'none',
    sockopt: {
      tcpFastOpen: true,
      tcpNoDelay: true,
      tcpKeepAlive: true,
      tcpUserTimeout: 10000,
    },
  }
  if (stream.security === 'reality') {
    stream.realitySettings = {
      serverName: node.sni || node.host || node.address,
      fingerprint: node.fingerprint || 'chrome',
      publicKey: node.publicKey ?? '',
      shortId: node.shortId ?? '',
      spiderX: node.spiderX ?? '',
    }
  } else if (stream.security === 'tls') {
    stream.tlsSettings = {
      serverName: node.sni || node.host || node.address,
      allowInsecure: node.allowInsecure === true,
    }
  }
  if (stream.network === 'ws') {
    stream.wsSettings = {
      path: node.path || '/',
      headers: node.host === '' ? {} : { Host: node.host },
    }
  } else if (stream.network === 'grpc') {
    stream.grpcSettings = { serviceName: node.path || '' }
  } else if (stream.network === 'http') {
    stream.httpSettings = { path: node.path || '/', host: node.host === '' ? [] : [node.host] }
  }
  return stream
}

function toXrayOutbound(node) {
  if (node.supported !== true) throw new Error(`协议 ${node.protocol} 不能直接生成 Xray outbound`)
  if (node.protocol === 'vless') {
    return {
      tag: 'proxy',
      protocol: 'vless',
      settings: {
        vnext: [{
          address: node.address,
          port: node.port,
          users: [{
            id: node.uuid,
            encryption: 'none',
            ...(node.flow === '' ? {} : { flow: node.flow }),
          }],
        }],
      },
      streamSettings: streamSettingsFor(node),
      mux: { enabled: false },
    }
  }
  if (node.protocol === 'vmess') {
    return {
      tag: 'proxy',
      protocol: 'vmess',
      settings: {
        vnext: [{
          address: node.address,
          port: node.port,
          users: [{ id: node.uuid, alterId: node.alterId ?? 0, security: node.cipher || 'auto' }],
        }],
      },
      streamSettings: streamSettingsFor(node),
      mux: { enabled: false },
    }
  }
  if (node.protocol === 'trojan') {
    return {
      tag: 'proxy',
      protocol: 'trojan',
      settings: {
        servers: [{ address: node.address, port: node.port, password: node.password }],
      },
      streamSettings: streamSettingsFor(node),
      mux: { enabled: false },
    }
  }
  if (node.protocol === 'ss') {
    return {
      tag: 'proxy',
      protocol: 'shadowsocks',
      settings: {
        servers: [{ address: node.address, port: node.port, method: node.method, password: node.password }],
      },
      streamSettings: {
        network: 'tcp',
        security: 'none',
        sockopt: { tcpFastOpen: true, tcpNoDelay: true, tcpKeepAlive: true },
      },
      mux: { enabled: false },
    }
  }
  throw new Error(`unsupported protocol: ${node.protocol}`)
}

function buildXrayConfig(node, port) {
  return {
    log: { loglevel: 'warning' },
    inbounds: [{
      tag: 'socks',
      listen: '127.0.0.1',
      port,
      protocol: 'socks',
      settings: { auth: 'noauth', udp: true },
      sniffing: { enabled: true, destOverride: ['http', 'tls'] },
    }],
    outbounds: [
      toXrayOutbound(node),
      { tag: 'direct', protocol: 'freedom' },
      { tag: 'block', protocol: 'blackhole' },
    ],
    routing: { domainStrategy: 'AsIs', rules: [] },
  }
}

function sourceSummary(source) {
  return {
    id: source.id,
    label: source.label,
    url: source.url,
    ...(Array.isArray(source.fallback) && source.fallback.length > 0 ? { fallback: source.fallback } : {}),
  }
}

function publicNodeText(node, index) {
  return `${index + 1}. ${node.remark || '(no remark)'} | ${node.protocol} ${node.address}:${node.port} | TCP ${node.tcpMs ?? '-'}ms | TLS ${node.tlsMs ?? '-'}ms${node.error ? ` | ${node.error}` : ''}`
}

export { parseBody, probeNodes }

export function createPublicNodeService(rawConfig) {
  const config = rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {}
  const timeoutMs = Number(config.timeoutMs ?? 20000)
  const probeMaxNodes = Math.max(5, Math.min(100, Number(config.probeMaxNodes ?? 40)))
  const probeSamples = Math.max(1, Math.min(3, Number(config.probeSamples ?? 1)))
  const probeTimeoutMs = Math.max(500, Math.min(10000, Number(config.probeTimeoutMs ?? 2500)))
  const outputDir = config.outputDir || path.join(os.homedir(), '.dsh', 'node-tune', 'exports')
  const cachePath = config.cachePath || path.join(os.homedir(), '.dsh', 'node-tune', 'public-cache.json')
  const settingsPath = config.settingsPath || path.join(os.homedir(), '.dsh', 'node-tune', 'public-settings.json')
  let sourceList = Array.isArray(config.sources) && config.sources.length > 0 ? config.sources : DEFAULT_SOURCES
  let autoEnabled = config.auto !== false
  let intervalMs = Math.max(60000, Math.min(24 * 60 * 60 * 1000, Number(config.intervalMs ?? 30 * 60 * 1000)))
  let lastFetched = []
  let lastProbed = []
  let bestNode = null
  let cachedCount = 0
  let lastRefresh = null
  let refreshPromise = null
  let autoTimer = null
  let autoBootTimer = null

  function sanitizeNode(node) {
    if (node === null || node === undefined) return null
    return {
      remark: node.remark,
      protocol: node.protocol,
      address: node.address,
      port: node.port,
      network: node.network,
      security: node.security,
      source: node.source,
      tcpMs: node.tcpMs,
      tlsMs: node.tlsMs,
      scoreMs: node.scoreMs,
      updatedAt: lastRefresh,
    }
  }

  function loadCache() {
    try {
      if (!fs.existsSync(cachePath)) return
      const cached = JSON.parse(fs.readFileSync(cachePath, 'utf8'))
      if (cached.best !== undefined && cached.best !== null) {
        bestNode = cached.best
        lastRefresh = cached.updatedAt ?? null
        cachedCount = Number(cached.count ?? 1)
        lastFetched = [bestNode]
        lastProbed = [bestNode]
      }
    } catch {}
  }

  function saveCache() {
    try {
      fs.mkdirSync(path.dirname(cachePath), { recursive: true })
      fs.writeFileSync(cachePath, `${JSON.stringify({ updatedAt: lastRefresh, best: bestNode, count: lastProbed.length }, null, 2)}\n`, 'utf8')
    } catch (error) {
      console.log(`[dsh-node-tune] public cache write failed: ${error instanceof Error ? error.message : String(error)}`)
    }
  }

  function writeFastestFiles(nodes) {
    if (nodes.length === 0) return null
    try {
      fs.mkdirSync(outputDir, { recursive: true })
      const bestFile = path.join(outputDir, 'public-nodes-best.txt')
      fs.writeFileSync(bestFile, `# Node Turbo fastest public node\nupdated: ${lastRefresh}\n${nodes[0].raw}\n`, 'utf8')
      const topFile = path.join(outputDir, 'public-nodes-top10.txt')
      fs.writeFileSync(topFile, `# Node Turbo top public nodes\nupdated: ${lastRefresh}\n${nodes.slice(0, 10).map(node => node.raw).join('\n')}\n`, 'utf8')
      return { bestFile, topFile }
    } catch (error) {
      console.log(`[dsh-node-tune] public export write failed: ${error instanceof Error ? error.message : String(error)}`)
      return null
    }
  }

  async function refresh() {
    if (refreshPromise !== null) return refreshPromise
    refreshPromise = (async () => {
      const fetched = await probe('us', probeSamples, probeTimeoutMs, probeMaxNodes)
      const good = Array.isArray(lastProbed) ? lastProbed.filter(node => node.error === undefined || node.error === null) : []
      lastRefresh = new Date().toISOString()
      bestNode = good[0] ?? null
      cachedCount = good.length
      lastProbed = good
      lastFetched = good
      const files = writeFastestFiles(good)
      saveCache()
      return {
        ok: bestNode !== null,
        updatedAt: lastRefresh,
        count: fetched.count,
        alive: good.length,
        best: sanitizeNode(bestNode),
        files,
        sources: fetched.sources,
        error: bestNode === null ? '没有探测到可用公开节点' : null,
      }
    })()
    try {
      return await refreshPromise
    } finally {
      refreshPromise = null
    }
  }

  function status() {
    return {
      auto: autoEnabled,
      intervalMs,
      lastRefresh,
      best: sanitizeNode(bestNode),
      cachedCount,
      cachePath,
      outputDir,
      sources: sourceList.map(sourceSummary),
    }
  }

  function settings() {
    return { auto: autoEnabled, intervalMs, sources: sourceList.map(sourceSummary) }
  }

  function normalizeSources(input) {
    if (!Array.isArray(input)) return []
    return input.map((entry, index) => {
      if (entry === null || typeof entry !== 'object') return null
      const url = String(entry.url ?? '').trim()
      if (!/^https?:\/\//i.test(url)) return null
      return {
        id: String(entry.id ?? `custom-${index + 1}`),
        label: String(entry.label ?? entry.id ?? `custom-${index + 1}`),
        url,
        fallback: Array.isArray(entry.fallback) ? entry.fallback.filter(value => typeof value === 'string') : [],
      }
    }).filter(Boolean)
  }

  function saveSettings() {
    try {
      fs.mkdirSync(path.dirname(settingsPath), { recursive: true })
      fs.writeFileSync(settingsPath, `${JSON.stringify(settings(), null, 2)}\n`, 'utf8')
    } catch (error) {
      console.log(`[dsh-node-tune] public settings write failed: ${error instanceof Error ? error.message : String(error)}`)
    }
  }

  function loadSettings() {
    try {
      if (!fs.existsSync(settingsPath)) return
      const saved = JSON.parse(fs.readFileSync(settingsPath, 'utf8'))
      if (saved.auto !== undefined) autoEnabled = saved.auto !== false
      if (Number.isFinite(Number(saved.intervalMs))) intervalMs = Math.max(60000, Math.min(24 * 60 * 60 * 1000, Number(saved.intervalMs)))
      const savedSources = normalizeSources(saved.sources)
      if (savedSources.length > 0) sourceList = savedSources
    } catch {}
  }

  function setSettings(next) {
    if (next !== null && typeof next === 'object') {
      if (next.auto !== undefined) autoEnabled = next.auto !== false
      if (Number.isFinite(Number(next.intervalMs))) intervalMs = Math.max(60000, Math.min(24 * 60 * 60 * 1000, Number(next.intervalMs)))
      if (Array.isArray(next.sources)) sourceList = normalizeSources(next.sources)
    }
    saveSettings()
    stopAuto()
    if (autoEnabled) startAuto()
    return settings()
  }

  function startAuto() {
    if (!autoEnabled) return
    loadCache()
    stopAuto()
    const run = () => {
      refresh().catch(error => console.log(`[dsh-node-tune] public refresh failed: ${error instanceof Error ? error.message : String(error)}`))
    }
    autoBootTimer = setTimeout(run, 3000)
    autoBootTimer.unref?.()
    autoTimer = setInterval(run, intervalMs)
    autoTimer.unref?.()
  }

  function stopAuto() {
    if (autoTimer !== null) clearInterval(autoTimer)
    if (autoBootTimer !== null) clearTimeout(autoBootTimer)
    autoTimer = null
    autoBootTimer = null
  }

  async function fetchNodes(scope = 'us', limit = 300) {
    const results = await Promise.all(sourceList.map(source => loadSource(source, timeoutMs)))
    const seen = new Set()
    const buckets = results.map(result => result.nodes.filter(node => {
      if (seen.has(node.id)) return false
      seen.add(node.id)
      if (scope === 'us' && node.country !== 'US') return false
      return scope === 'all' || scope === 'us' || scope === 'current'
    }))
    const sourceCounts = results.map(result => result.nodes.length)
    const nodes = []
    const target = Math.max(1, Math.min(500, limit))
    let cursor = 0
    while (nodes.length < target && buckets.some(bucket => bucket.length > 0)) {
      const bucket = buckets[cursor % buckets.length]
      if (bucket.length > 0) nodes.push(bucket.shift())
      cursor += 1
      if (cursor > 10000) break
    }
    lastFetched = nodes
    return {
      sources: results.map((result, index) => ({
        id: result.source.id,
        label: result.source.label,
        ok: result.error === null,
        count: sourceCounts[index],
        url: result.url,
        error: result.error,
      })),
      scope,
      count: lastFetched.length,
      nodes: lastFetched.map(node => ({ ...node, raw: undefined })),
    }
  }

  async function probe(scope = 'us', samples = 2, requestTimeoutMs = 3000, maxNodes = 40) {
    const fetched = await fetchNodes(scope, Math.max(1, Math.min(500, maxNodes)))
    if (fetched.count === 0) return { ...fetched, results: [] }
    const results = await probeNodes(lastFetched, Math.max(1, Math.min(3, samples)), Math.max(500, Math.min(10000, requestTimeoutMs)), Math.max(1, Math.min(100, maxNodes)))
    lastProbed = results
    return { ...fetched, results: results.map(node => ({ ...node, raw: undefined })) }
  }

  function exportNodes(format = 'v2ray', count = 20, index = 0) {
    const sourceList = lastProbed.length > 0 ? lastProbed : lastFetched
    const list = sourceList.filter(node => node.error === undefined || node.error === null)
    if (list.length === 0) return { ok: false, error: '没有可导出的节点，请先运行 public_nodes_fetch 或 public_nodes_probe' }
    const outputDir = config.outputDir || path.join(os.homedir(), '.dsh', 'node-tune', 'exports')
    fs.mkdirSync(outputDir, { recursive: true })
    const stamp = new Date().toISOString().replace(/[:.]/g, '-')
    if (format === 'xray') {
      const node = list[Math.max(0, Math.min(list.length - 1, Number(index) || 0))]
      let xrayConfig
      try {
        xrayConfig = buildXrayConfig(node, Number(config.localPort ?? 10810))
      } catch (error) {
        return { ok: false, error: error instanceof Error ? error.message : String(error) }
      }
      const file = path.join(outputDir, `public-node-${stamp}.json`)
      fs.writeFileSync(file, `${JSON.stringify(xrayConfig, null, 2)}\n`, 'utf8')
      return {
        ok: true,
        format,
        file,
        count: 1,
        node: { ...node, raw: undefined },
        note: `Xray config written; inbound SOCKS 127.0.0.1:${Number(config.localPort ?? 10810)}`,
      }
    }
    const selected = list.slice(0, Math.max(1, Math.min(200, Number(count) || 20)))
    const file = path.join(outputDir, `public-nodes-${stamp}.txt`)
    const header = `# Node Turbo public nodes\nexported: ${new Date().toISOString()}\ncount: ${selected.length}\n`
    fs.writeFileSync(file, `${header}${selected.map(node => node.raw).join('\n')}\n`, 'utf8')
    return {
      ok: true,
      format: 'v2ray',
      file,
      count: selected.length,
      nodes: selected.map((node, position) => ({ rank: position + 1, remark: node.remark, protocol: node.protocol, tcpMs: node.tcpMs, tlsMs: node.tlsMs })),
    }
  }

  loadSettings()
  loadCache()

  return {
    fetchNodes,
    probe,
    exportNodes,
    refresh,
    status,
    settings,
    setSettings,
    startAuto,
    stopAuto,
    sources: () => sourceList.map(sourceSummary),
  }
}

export function publicNodeTools(service) {
  const tool = definition => ({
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
  })

  return [
    tool({
      name: 'public_nodes_sources',
      description: 'List the built-in GitHub-hosted public v2ray node feeds used by this plugin. These are public shared nodes, not the user\'s own VPN.',
      parameters: { type: 'object', additionalProperties: false, properties: {} },
      outputSchema: { type: 'object', additionalProperties: true, properties: { sources: { type: 'array', items: { type: 'object', additionalProperties: true } } } },
      async execute() {
        return { sources: service.sources() }
      },
      render: value => [`公开节点源（GitHub / CDN）:`, ...value.sources.map((source, index) => `${index + 1}. ${source.label}\n   ${source.url}`)].join('\n'),
    }),
    tool({
      name: 'public_nodes_status',
      description: 'Show the public-node auto-refresh schedule, last refresh time, cached count, and the current fastest public node.',
      parameters: { type: 'object', additionalProperties: false, properties: {} },
      outputSchema: { type: 'object', additionalProperties: true, properties: { auto: { type: 'boolean' }, best: { type: 'object', additionalProperties: true } } },
      async execute() {
        return service.status()
      },
      render: value => [
        `自动更新: ${value.auto ? 'on' : 'off'} | 间隔: ${Math.round(value.intervalMs / 60000)} 分钟`,
        `最近刷新: ${value.lastRefresh ?? '尚未刷新'}`,
        value.best === null || value.best === undefined
          ? '最快公开节点: 暂无（等待首次刷新）'
          : `最快公开节点: ${value.best.remark} | ${value.best.protocol} ${value.best.address}:${value.best.port} | TCP ${value.best.tcpMs ?? '-'}ms | TLS ${value.best.tlsMs ?? '-'}ms | ${value.best.source}`,
        `缓存: ${value.cachePath}`,
        `导出目录: ${value.outputDir}`,
      ].join('\n'),
    }),
    tool({
      name: 'public_nodes_refresh',
      description: 'Fetch all public GitHub feeds, probe candidates, update the fastest-node cache, and write public-nodes-best.txt / public-nodes-top10.txt.',
      parameters: { type: 'object', additionalProperties: false, properties: {} },
      outputSchema: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, best: { type: 'object', additionalProperties: true }, updatedAt: { type: 'string' } } },
      async execute() {
        return service.refresh()
      },
      render: value => value.ok === false
        ? `刷新失败：${value.error ?? '没有可用节点'}`
        : [`公开节点已刷新: ${value.updatedAt}`, `候选 ${value.count}，可用 ${value.alive}`, `最快: ${value.best?.remark ?? '-'} | TCP ${value.best?.tcpMs ?? '-'}ms | TLS ${value.best?.tlsMs ?? '-'}ms`, `文件: ${value.files?.bestFile ?? '-'}`, `Top10: ${value.files?.topFile ?? '-'}`].join('\n'),
    }),
    tool({
      name: 'public_nodes_best',
      description: 'Return the current fastest public node from the auto-refresh cache.',
      parameters: { type: 'object', additionalProperties: false, properties: {} },
      outputSchema: { type: 'object', additionalProperties: true, properties: { best: { type: 'object', additionalProperties: true } } },
      async execute() {
        const status = service.status()
        return { best: status.best, lastRefresh: status.lastRefresh }
      },
      render: value => value.best === null || value.best === undefined
        ? '暂无缓存的最快公开节点；运行 public_nodes_refresh'
        : [`最快公开节点: ${value.best.remark}`, `${value.best.protocol} ${value.best.address}:${value.best.port}`, `TCP ${value.best.tcpMs ?? '-'}ms | TLS ${value.best.tlsMs ?? '-'}ms`, `来源: ${value.best.source} | 更新: ${value.best.updatedAt ?? '-'}`].join('\n'),
    }),
    tool({
      name: 'public_nodes_fetch',
      description: 'Fetch public GitHub node feeds and parse vmess/vless/trojan/shadowsocks/hysteria2 links. scope=us keeps only profiles whose remark indicates the United States.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          scope: { type: 'string', enum: ['us', 'all'], description: 'us or all. Defaults to us.' },
          limit: { type: 'integer', description: 'Maximum nodes to keep, 1-500. Defaults to 100.' },
        },
      },
      outputSchema: { type: 'object', additionalProperties: true, properties: { count: { type: 'integer' }, sources: { type: 'array', items: { type: 'object', additionalProperties: true } }, nodes: { type: 'array', items: { type: 'object', additionalProperties: true } } } },
      async execute(args) {
        return service.fetchNodes(typeof args.scope === 'string' ? args.scope : 'us', Number(args.limit ?? 100))
      },
      render: value => [
        `范围 ${value.scope} | 获取 ${value.count} 个节点`,
        ...value.sources.map(source => `- ${source.label}: ${source.ok ? `${source.count} 条` : `失败 ${source.error}`}`),
        ...value.nodes.slice(0, 10).map((node, index) => publicNodeText(node, index)),
      ].join('\n'),
    }),
    tool({
      name: 'public_nodes_probe',
      description: 'Fetch public nodes and measure TCP/TLS handshake latency. Returns a ranked, disposable public-node list; do not send credentials through these nodes.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          scope: { type: 'string', enum: ['us', 'all'], description: 'us or all. Defaults to us.' },
          samples: { type: 'integer', description: 'Samples per node, 1-3. Defaults to 2.' },
          timeoutMs: { type: 'integer', description: 'Per-sample timeout, 500-10000 ms. Defaults to 3000.' },
          maxNodes: { type: 'integer', description: 'Maximum nodes to probe, 1-100. Defaults to 40.' },
        },
      },
      outputSchema: { type: 'object', additionalProperties: true, properties: { count: { type: 'integer' }, results: { type: 'array', items: { type: 'object', additionalProperties: true } } } },
      async execute(args) {
        return service.probe(
          typeof args.scope === 'string' ? args.scope : 'us',
          Number(args.samples ?? 2),
          Number(args.timeoutMs ?? 3000),
          Number(args.maxNodes ?? 40),
        )
      },
      render: value => {
        if (!Array.isArray(value.results)) return `没有结果：${value.error ?? 'unknown'}`
        return [
          `公开节点探测: ${value.count} 个候选，前 ${value.results.length} 个结果`,
          ...value.results.slice(0, 20).map((node, index) => publicNodeText(node, index)),
        ].join('\n')
      },
    }),
    tool({
      name: 'public_nodes_export',
      description: 'Export the last fetched/probed public nodes. v2ray writes a subscription text file; xray writes an Xray JSON config for one selected node. Public nodes are untrusted.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          format: { type: 'string', enum: ['v2ray', 'xray'], description: 'v2ray subscription text or one Xray config. Defaults to v2ray.' },
          count: { type: 'integer', description: 'Number of v2ray links to export, 1-200. Defaults to 20.' },
          index: { type: 'integer', description: 'Zero-based node index for xray format. Defaults to 0 (best).' },
        },
      },
      outputSchema: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, file: { type: 'string' }, count: { type: 'integer' } } },
      async execute(args) {
        return service.exportNodes(
          typeof args.format === 'string' ? args.format : 'v2ray',
          Number(args.count ?? 20),
          Number(args.index ?? 0),
        )
      },
      render: value => value.ok === false
        ? `导出失败：${value.error}`
        : [`已导出 ${value.count} 个节点`, `文件: ${value.file}`, value.note ?? ''].filter(Boolean).join('\n'),
    }),
  ]
}
