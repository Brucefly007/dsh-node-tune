/**
 * v2rayN node doctor.
 *
 * Reads a local v2rayN installation, lists its profiles, measures TCP/TLS
 * reachability for candidate nodes, and applies safe Xray transport options
 * (TCP Fast Open / no-delay / keepalive / user-timeout) with backups.
 *
 * Nothing here starts, stops, or downloads a proxy core. It only edits
 * configuration files that the user already owns.
 */
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import net from 'node:net'
import tls from 'node:tls'
import { performance } from 'node:perf_hooks'

const BACKUP_TAG = 'node-tune'

function round(value) {
  return Number.isFinite(value) ? Math.round(value * 10) / 10 : null
}

function p50(values) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b)
  if (sorted.length === 0) return null
  return round(sorted[Math.floor((sorted.length - 1) / 2)])
}

function p95(values) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b)
  if (sorted.length === 0) return null
  return round(sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * 0.95))])
}

function isUsProfile(profile) {
  const remarks = String(profile.Remarks ?? '')
  const address = String(profile.Address ?? '').toLowerCase()
  return remarks.includes('美国') || remarks.includes('🇺🇸') || /(^|[.\-_])us[.\-_0-9]/.test(address)
}

function publicProfile(profile) {
  return {
    indexId: String(profile.IndexId),
    remarks: String(profile.Remarks ?? ''),
    address: String(profile.Address ?? ''),
    port: Number(profile.Port ?? 443),
    network: String(profile.Network ?? ''),
    streamSecurity: String(profile.StreamSecurity ?? ''),
    flow: String(profile.Flow ?? ''),
    sni: String(profile.Sni ?? ''),
    configType: profile.ConfigType,
    coreType: profile.CoreType,
    isUs: isUsProfile(profile),
  }
}

function safeReadJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

function findV2rayNPath(configured) {
  if (typeof configured === 'string' && configured.trim() !== '') {
    const candidate = configured.trim()
    if (fs.existsSync(path.join(candidate, 'guiConfigs', 'guiNConfig.json'))) return candidate
  }
  const home = os.homedir()
  const candidates = [
    path.join(home, 'Desktop', 'v2rayN-windows-64-SelfContained'),
    path.join(home, 'Desktop', 'v2rayN-windows-64'),
    path.join(home, 'Desktop', 'v2rayN'),
    path.join(home, 'Downloads', 'v2rayN-windows-64-SelfContained'),
  ]
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, 'guiConfigs', 'guiNConfig.json'))) return candidate
  }
  return null
}

async function readProfiles(dbPath) {
  try {
    const { DatabaseSync } = await import('node:sqlite')
    const db = new DatabaseSync(dbPath, { readOnly: true })
    try {
      const rows = db.prepare(
        'SELECT IndexId, ConfigType, Address, Port, Network, Remarks, StreamSecurity, Subid, IsSub, Sni, Flow, CoreType, Fingerprint, PublicKey, ShortId FROM ProfileItem',
      ).all()
      return rows.map(row => ({ ...row }))
    } finally {
      db.close()
    }
  } catch (error) {
    return { error: error instanceof Error ? error.message : String(error) }
  }
}

function readActive(guiPath, dbPath) {
  const gui = safeReadJson(guiPath)
  const activeId = String(gui.IndexId ?? '')
  return { gui, activeId }
}

function findProxyOutbound(xrayConfig) {
  const outbounds = Array.isArray(xrayConfig.outbounds) ? xrayConfig.outbounds : []
  return outbounds.find(item => item?.tag === 'proxy') ?? outbounds.find(item => ['vless', 'vmess', 'trojan', 'shadowsocks'].includes(item?.protocol))
}

function summarizeState(root, profileRows, gui) {
  const xrayPath = path.join(root, 'binConfigs', 'config.json')
  let xray = null
  let xrayError = null
  try {
    xray = safeReadJson(xrayPath)
  } catch (error) {
    xrayError = error instanceof Error ? error.message : String(error)
  }
  const proxy = xray === null ? null : findProxyOutbound(xray)
  const activeId = String(gui.IndexId ?? '')
  const active = profileRows.find(row => String(row.IndexId) === activeId) ?? null
  const inbound = Array.isArray(xray?.inbounds) ? xray.inbounds[0] : null
  return {
    found: true,
    root,
    guiConfigPath: path.join(root, 'guiConfigs', 'guiNConfig.json'),
    dbPath: path.join(root, 'guiConfigs', 'guiNDB.db'),
    xrayConfigPath: xrayPath,
    active: active === null ? null : publicProfile(active),
    activeId,
    profileCount: profileRows.length,
    usCount: profileRows.filter(isUsProfile).length,
    socksPort: inbound?.port ?? null,
    xrayProtocol: proxy?.protocol ?? null,
    xrayAddress: proxy?.settings?.vnext?.[0]?.address ?? proxy?.settings?.servers?.[0]?.address ?? null,
    xrayPort: proxy?.settings?.vnext?.[0]?.port ?? proxy?.settings?.servers?.[0]?.port ?? null,
    optimized: proxy?.streamSettings?.sockopt !== undefined,
    xrayError,
  }
}

function backupPath(file) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  return `${file}.bak-${BACKUP_TAG}-${stamp}`
}

function writeJsonWithBackup(file, value) {
  const backup = backupPath(file)
  if (fs.existsSync(file)) fs.copyFileSync(file, backup)
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, 'utf8')
  return backup
}

function measureTcp(host, port, timeoutMs) {
  return new Promise(resolve => {
    const started = performance.now()
    const socket = net.connect({ host, port })
    let settled = false
    const finish = error => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve({ tcpMs: error === undefined ? round(performance.now() - started) : null, error })
    }
    socket.setTimeout(timeoutMs, () => finish('tcp timeout'))
    socket.once('connect', () => {
      const tcpMs = round(performance.now() - started)
      if (settled) return
      settled = true
      socket.destroy()
      resolve({ tcpMs })
    })
    socket.once('error', error => finish(error.code ?? error.message))
  })
}

function measureTls(host, port, servername, timeoutMs) {
  return new Promise(resolve => {
    const started = performance.now()
    const socket = tls.connect({
      host,
      port,
      servername: servername || host,
      rejectUnauthorized: false,
    })
    let settled = false
    const finish = (value) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(value)
    }
    socket.setTimeout(timeoutMs, () => finish({ tlsMs: null, error: 'tls timeout' }))
    socket.once('secureConnect', () => finish({ tlsMs: round(performance.now() - started) }))
    socket.once('error', error => finish({ tlsMs: null, error: error.code ?? error.message }))
  })
}

async function measureProfile(profile, samples, timeoutMs) {
  const tcp = []
  const tls = []
  let error = null
  for (let index = 0; index < samples; index += 1) {
    const tcpResult = await measureTcp(profile.Address, Number(profile.Port ?? 443), timeoutMs)
    if (tcpResult.tcpMs !== null) tcp.push(tcpResult.tcpMs)
    else error = tcpResult.error
    if (String(profile.StreamSecurity ?? '') === 'tls' || String(profile.StreamSecurity ?? '') === 'reality') {
      const tlsResult = await measureTls(profile.Address, Number(profile.Port ?? 443), String(profile.Sni ?? ''), timeoutMs)
      if (tlsResult.tlsMs !== null) tls.push(tlsResult.tlsMs)
      else error = tlsResult.error ?? error
    }
  }
  return {
    ...publicProfile(profile),
    tcpMs: p50(tcp),
    tlsMs: p50(tls),
    scoreMs: p50(tls) ?? p50(tcp),
    error,
  }
}

async function probeProfiles(profiles, samples, timeoutMs) {
  const queue = [...profiles]
  const results = []
  const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
    while (queue.length > 0) {
      const profile = queue.shift()
      results.push(await measureProfile(profile, samples, timeoutMs))
    }
  })
  await Promise.all(workers)
  return results.sort((left, right) => {
    const a = left.scoreMs ?? Number.POSITIVE_INFINITY
    const b = right.scoreMs ?? Number.POSITIVE_INFINITY
    return a - b
  })
}

function statusText(state, lastProbe) {
  if (state.found === false) return `v2rayN 未找到：${state.error}`
  const active = state.active
  const lines = [
    `v2rayN: ${state.root}`,
    `当前节点: ${active?.remarks ?? '(未知)'} | ${active?.address ?? '-'}:${active?.port ?? '-'} | ${active?.network ?? '-'} / ${active?.streamSecurity ?? '-'}`,
    `节点数: ${state.profileCount}（美国 ${state.usCount}） | SOCKS 端口: ${state.socksPort ?? '-'}`,
    `Xray 配置: ${state.xrayConfigPath} | sockopt: ${state.optimized ? '已启用' : '未启用'}`,
  ]
  if (state.xrayError) lines.push(`Xray 配置读取失败: ${state.xrayError}`)
  if (lastProbe !== null) lines.push(`最近测速: ${lastProbe.at} | 最佳: ${lastProbe.best?.remarks ?? '-'}`)
  return lines.join('\n')
}

function probeText(result) {
  if (result.found === false) return `v2rayN 未找到：${result.error ?? 'unknown'}`
  if (!Array.isArray(result.results)) return `未得到节点结果：${result.error ?? 'unknown'}`
  const lines = [
    `范围: ${result.scope} | 节点: ${result.count} | 样本: ${result.samples} | 超时: ${result.timeoutMs}ms`,
    '排名（按 TLS/TCP 延迟）:',
    ...result.results.slice(0, 15).map((item, index) =>
      `${index + 1}. ${item.remarks} | ${item.address}:${item.port} | TCP ${item.tcpMs ?? '-'}ms | TLS ${item.tlsMs ?? '-'}ms${item.error ? ` | ${item.error}` : ''}`),
  ]
  if (result.results.length > 15) lines.push(`... 其余 ${result.results.length - 15} 个节点省略`)
  return lines.join('\n')
}

export function createV2rayNService(rawConfig) {
  const config = rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {}
  let lastProbe = null

  function root() {
    return findV2rayNPath(config.path)
  }

  function load() {
    const base = root()
    if (base === null) return { found: false, error: '未检测到 guiConfigs/guiNConfig.json；可在配置里填写 v2rayN.path' }
    try {
      const gui = safeReadJson(path.join(base, 'guiConfigs', 'guiNConfig.json'))
      return { found: true, base, gui }
    } catch (error) {
      return { found: false, error: error instanceof Error ? error.message : String(error) }
    }
  }

  async function status() {
    const loaded = load()
    if (loaded.found === false) return loaded
    const profiles = await readProfiles(path.join(loaded.base, 'guiConfigs', 'guiNDB.db'))
    if (!Array.isArray(profiles)) return { found: true, root: loaded.base, error: profiles.error, active: null, profileCount: 0, usCount: 0 }
    return summarizeState(loaded.base, profiles, loaded.gui)
  }

  async function list(scope = 'us') {
    const loaded = load()
    if (loaded.found === false) return loaded
    const profiles = await readProfiles(path.join(loaded.base, 'guiConfigs', 'guiNDB.db'))
    if (!Array.isArray(profiles)) return { found: true, root: loaded.base, error: profiles.error, items: [] }
    const activeId = String(loaded.gui.IndexId ?? '')
    let selected = profiles
    if (scope === 'us') selected = profiles.filter(isUsProfile)
    else if (scope === 'current') selected = profiles.filter(row => String(row.IndexId) === activeId)
    return {
      found: true,
      root: loaded.base,
      scope,
      activeId,
      count: selected.length,
      items: selected.map(publicProfile),
    }
  }

  async function probe(scope = 'us', samples = 2, timeoutMs = 3000) {
    const listed = await list(scope)
    if (listed.found === false) return listed
    const rows = listed.items.map(item => ({
      IndexId: item.indexId,
      Remarks: item.remarks,
      Address: item.address,
      Port: item.port,
      Network: item.network,
      StreamSecurity: item.streamSecurity,
      Sni: item.sni,
      Flow: item.flow,
      ConfigType: item.configType,
      CoreType: item.coreType,
    }))
    // Keep probing bounded: a subscription can contain hundreds of profiles.
    const bounded = rows.slice(0, 80)
    const results = await probeProfiles(bounded, Math.max(1, Math.min(5, samples)), Math.max(500, Math.min(10000, timeoutMs)))
    const best = results.find(item => item.scoreMs !== null) ?? null
    lastProbe = {
      at: new Date().toISOString(),
      scope,
      best: best === null ? null : { remarks: best.remarks, address: best.address, tlsMs: best.tlsMs, tcpMs: best.tcpMs, indexId: best.indexId },
    }
    return {
      found: true,
      root: listed.root,
      scope,
      count: results.length,
      samples: Math.max(1, Math.min(5, samples)),
      timeoutMs: Math.max(500, Math.min(10000, timeoutMs)),
      results,
      best,
    }
  }

  async function optimize() {
    const loaded = load()
    if (loaded.found === false) return loaded
    const xrayPath = path.join(loaded.base, 'binConfigs', 'config.json')
    let xray
    try {
      xray = safeReadJson(xrayPath)
    } catch (error) {
      return { ok: false, error: `读取 Xray 配置失败: ${error instanceof Error ? error.message : String(error)}` }
    }
    const proxy = findProxyOutbound(xray)
    if (proxy === null) return { ok: false, error: 'Xray 配置中没有 proxy outbound' }
    const changes = []
    const stream = proxy.streamSettings ?? (proxy.streamSettings = {})
    const oldSockopt = stream.sockopt ?? {}
    stream.sockopt = {
      ...oldSockopt,
      tcpFastOpen: true,
      tcpNoDelay: true,
      tcpKeepAlive: true,
      tcpUserTimeout: 10000,
    }
    changes.push('proxy.streamSettings.sockopt: tcpFastOpen/tcpNoDelay/tcpKeepAlive/tcpUserTimeout')
    if (proxy.mux?.enabled === true) {
      proxy.mux.enabled = false
      changes.push('proxy.mux.enabled: false（Vision 下避免多路复用破坏 XTLS）')
    }

    const guiPath = path.join(loaded.base, 'guiConfigs', 'guiNConfig.json')
    const gui = loaded.gui
    if (gui.GuiItem?.EnableSecurityProtocolTls13 !== true) {
      gui.GuiItem = gui.GuiItem ?? {}
      gui.GuiItem.EnableSecurityProtocolTls13 = true
      changes.push('GuiItem.EnableSecurityProtocolTls13: true')
    }
    if (gui.CoreBasicItem?.MuxEnabled === true) {
      gui.CoreBasicItem.MuxEnabled = false
      changes.push('CoreBasicItem.MuxEnabled: false')
    }
    if (gui.CoreBasicItem?.EnableFragment === true) {
      gui.CoreBasicItem.EnableFragment = false
      changes.push('CoreBasicItem.EnableFragment: false')
    }
    if (gui.TunModeItem?.EnableTun === true && Number(gui.TunModeItem.Mtu ?? 0) > 1500) {
      gui.TunModeItem.Mtu = 1500
      changes.push('TunModeItem.Mtu: 1500')
    }

    const backups = [
      writeJsonWithBackup(xrayPath, xray),
      writeJsonWithBackup(guiPath, gui),
    ]
    const sidecar = path.join(loaded.base, 'binConfigs', 'config.node-tune.json')
    fs.writeFileSync(sidecar, `${JSON.stringify(xray, null, 2)}\n`, 'utf8')
    return {
      ok: true,
      root: loaded.base,
      backups,
      sidecar,
      changes,
      note: '已写入 binConfigs/config.json 和 config.node-tune.json；重启 v2rayN 后生效。',
    }
  }

  async function switchNode(indexId) {
    const loaded = load()
    if (loaded.found === false) return loaded
    const profiles = await readProfiles(path.join(loaded.base, 'guiConfigs', 'guiNDB.db'))
    if (!Array.isArray(profiles)) return { ok: false, error: profiles.error }
    const target = profiles.find(row => String(row.IndexId) === String(indexId))
    if (target === undefined) return { ok: false, error: `找不到节点 ${indexId}` }
    const guiPath = path.join(loaded.base, 'guiConfigs', 'guiNConfig.json')
    const gui = loaded.gui
    gui.IndexId = String(indexId)
    const backup = writeJsonWithBackup(guiPath, gui)
    return {
      ok: true,
      backup,
      active: publicProfile(target),
      note: '已更新 guiNConfig.json 的 IndexId；重启 v2rayN 后切换到该节点。',
    }
  }

  return { status, list, probe, optimize, switchNode, getLastProbe: () => lastProbe, root }
}

export function v2rayNTools(service) {
  const tool = (definition) => ({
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
      name: 'v2rayn_status',
      description: 'Inspect the local v2rayN installation: active profile, profile counts, SOCKS port, Xray config path, and whether transport tuning is applied.',
      parameters: { type: 'object', additionalProperties: false, properties: {} },
      outputSchema: { type: 'object', additionalProperties: true, properties: { found: { type: 'boolean' } } },
      async execute() {
        return service.status()
      },
      render: value => statusText(value, service.getLastProbe()),
    }),
    tool({
      name: 'v2rayn_list',
      description: 'List v2rayN profiles, optionally only US profiles or the current profile. Credentials and UUIDs are omitted.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          scope: { type: 'string', enum: ['us', 'all', 'current'], description: 'Which profiles to list. Defaults to us.' },
        },
      },
      outputSchema: { type: 'object', additionalProperties: true, properties: { found: { type: 'boolean' }, items: { type: 'array', items: { type: 'object', additionalProperties: true } } } },
      async execute(args) {
        return service.list(typeof args.scope === 'string' ? args.scope : 'us')
      },
      render: value => {
        if (value.found === false) return `v2rayN 未找到：${value.error}`
        return [`v2rayN: ${value.root}`, `范围: ${value.scope} | 数量: ${value.count}`, ...value.items.slice(0, 30).map((item, index) => `${index + 1}. ${item.remarks} | ${item.address}:${item.port} | ${item.network}/${item.streamSecurity}${item.isUs ? ' | US' : ''}`)].join('\n')
      },
    }),
    tool({
      name: 'v2rayn_probe',
      description: 'Measure TCP and TLS handshake latency for v2rayN profiles and rank them. Use scope=us before choosing a faster US node.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          scope: { type: 'string', enum: ['us', 'all', 'current'], description: 'Profiles to probe. Defaults to us.' },
          samples: { type: 'integer', description: 'Samples per profile, 1-5. Defaults to 2.' },
          timeoutMs: { type: 'integer', description: 'Per-sample timeout, 500-10000 ms. Defaults to 3000.' },
        },
      },
      outputSchema: { type: 'object', additionalProperties: true, properties: { found: { type: 'boolean' }, results: { type: 'array', items: { type: 'object', additionalProperties: true } } } },
      async execute(args, exec) {
        return service.probe(
          typeof args.scope === 'string' ? args.scope : 'us',
          Number(args.samples ?? 2),
          Number(args.timeoutMs ?? 3000),
        )
      },
      render: probeText,
    }),
    tool({
      name: 'v2rayn_optimize',
      description: 'Apply safe Xray transport tuning to the active config: TCP Fast Open, TCP no-delay, keepalive, TCP user timeout, TLS 1.3, and disable harmful Vision mux. Writes timestamped backups.',
      parameters: { type: 'object', additionalProperties: false, properties: {} },
      outputSchema: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, changes: { type: 'array', items: { type: 'string' } } } },
      async execute() {
        return service.optimize()
      },
      render: value => value.ok === false
        ? `未应用：${value.error}`
        : [`已优化 v2rayN 配置: ${value.root}`, ...value.changes.map(item => `- ${item}`), `备份: ${value.backups.join(' | ')}`, value.note].join('\n'),
    }),
    tool({
      name: 'v2rayn_switch',
      description: 'Select a v2rayN profile by IndexId (for example the fastest result returned by v2rayn_probe). Updates guiNConfig.json with a backup; restart v2rayN to apply.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          indexId: { type: 'string', description: 'Target ProfileItem.IndexId.' },
        },
        required: ['indexId'],
      },
      outputSchema: { type: 'object', additionalProperties: true, properties: { ok: { type: 'boolean' }, active: { type: 'object', additionalProperties: true } } },
      async execute(args) {
        return service.switchNode(String(args.indexId ?? ''))
      },
      render: value => value.ok === false
        ? `未切换：${value.error}`
        : [`已选择: ${value.active.remarks} | ${value.active.address}:${value.active.port}`, `备份: ${value.backup}`, value.note].join('\n'),
    }),
  ]
}
