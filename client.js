/**
 * Node Turbo — Client half.
 *
 * A compact composer-dock status pill that reads the loopback relay's status
 * endpoint. It never sends model content or credentials to the page.
 */
window.__ModuleLoader__.load({
  id: '@local/dsh-node-tune',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const NS = 'nodeTune'
    const STATUS_URL = 'http://127.0.0.1:3219/__node_tune__/status'

    const EN = {
      label: 'Node Turbo',
      warm: 'warm',
      offline: 'relay offline',
      detail: 'Warm TLS sockets',
    }

    const ZH = {
      label: '节点加速',
      warm: '热连接',
      offline: '中继未连接',
      detail: '已预热的 TLS 连接',
    }

    const CSS = `
.nt-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-height: 24px;
  padding: 0 9px;
  border: 1px solid var(--dsw-alias-border-secondary, rgba(127, 127, 127, 0.22));
  border-radius: 999px;
  background: var(--dsw-alias-bg-elevated, transparent);
  color: var(--dsw-alias-label-secondary, inherit);
  font-size: 12px;
  line-height: 1;
  white-space: nowrap;
  max-width: 280px;
  overflow: hidden;
  text-overflow: ellipsis;
  user-select: none;
  cursor: default;
}
.nt-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--dsw-alias-label-caption, #888);
  flex: none;
}
.nt-dot[data-on="true"] {
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.14);
}
.nt-meta {
  color: var(--dsw-alias-label-tertiary, inherit);
  font-variant-numeric: tabular-nums;
  overflow: hidden;
  text-overflow: ellipsis;
}
.nt-settings {
  display: flex;
  flex-direction: column;
  gap: 12px;
  max-width: 760px;
  color: var(--dsw-alias-label-primary);
}
.nt-settings h2 {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.nt-settings p {
  margin: 0;
  color: var(--dsw-alias-label-secondary);
  font-size: 13px;
  line-height: 1.5;
}
.nt-settings h3 {
  margin: 8px 0 0;
  padding-top: 10px;
  border-top: 1px solid var(--dsw-alias-border-secondary, rgba(127, 127, 127, 0.2));
  font-size: 14px;
  font-weight: 600;
}
.nt-settings input[type="text"],
.nt-settings input[type="number"] {
  box-sizing: border-box;
  min-height: 30px;
  padding: 4px 8px;
  border: 1px solid var(--dsw-alias-border-secondary, rgba(127, 127, 127, 0.28));
  border-radius: 7px;
  background: var(--dsw-alias-bg-base, transparent);
  color: var(--dsw-alias-label-primary);
  font: inherit;
  font-size: 12px;
}
.nt-settings-check {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--dsw-alias-label-secondary);
  font-size: 12px;
  white-space: nowrap;
}
.nt-settings textarea {
  box-sizing: border-box;
  width: 100%;
  min-height: 150px;
  resize: vertical;
  padding: 10px 12px;
  border: 1px solid var(--dsw-alias-border-secondary, rgba(127, 127, 127, 0.28));
  border-radius: 8px;
  background: var(--dsw-alias-bg-base, transparent);
  color: var(--dsw-alias-label-primary);
  font: inherit;
  font-size: 12px;
  line-height: 1.5;
}
.nt-settings-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.nt-settings button {
  min-height: 30px;
  padding: 0 12px;
  border: 1px solid var(--dsw-alias-border-secondary, rgba(127, 127, 127, 0.28));
  border-radius: 7px;
  background: var(--dsw-alias-bg-elevated, transparent);
  color: var(--dsw-alias-label-primary);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}
.nt-settings button:hover {
  background: var(--dsw-alias-interactive-bg-hover, rgba(127, 127, 127, 0.1));
}
.nt-settings button:disabled {
  opacity: 0.5;
  cursor: default;
}
.nt-settings-message {
  min-height: 18px;
  color: var(--dsw-alias-label-tertiary, inherit);
  font-size: 12px;
}
.nt-settings-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}
.nt-settings-node {
  display: flex;
  align-items: baseline;
  gap: 8px;
  padding: 7px 9px;
  border: 1px solid var(--dsw-alias-border-secondary, rgba(127, 127, 127, 0.2));
  border-radius: 7px;
  font-size: 12px;
}
.nt-settings-node span:last-child {
  margin-left: auto;
  color: var(--dsw-alias-label-tertiary, inherit);
  font-variant-numeric: tabular-nums;
}
    `.trim()

    function NodeTunePill(props) {
      const t = typeof props.t === 'function' ? props.t : key => key
      const [payload, setPayload] = React.useState(null)
      const [reachable, setReachable] = React.useState(true)

      React.useEffect(() => {
        let alive = true
        let timer = null
        const load = async () => {
          try {
            const response = await fetch(STATUS_URL, { cache: 'no-store' })
            if (!response.ok) throw new Error('status request failed')
            const value = await response.json()
            if (alive) {
              setPayload(value)
              setReachable(true)
            }
          } catch {
            if (alive) setReachable(false)
          }
        }
        load()
        timer = setInterval(load, 5000)
        return () => {
          alive = false
          if (timer !== null) clearInterval(timer)
        }
      }, [])

      const upstream = payload?.upstreams?.[0]
      const v2rayN = payload?.v2rayN
      const v2Active = v2rayN?.found === true ? v2rayN.active : null
      const publicState = payload?.publicNodes
      const publicBest = publicState?.best ?? null
      const online = reachable && (upstream?.listening === true || v2Active !== null || publicBest !== null)
      const label = publicBest !== null
        ? `公开 ${publicBest.remark} · ${publicBest.tlsMs ?? publicBest.tcpMs ?? '-'}ms`
        : v2Active !== null
          ? `${v2Active.remarks} · ${v2Active.address}:${v2Active.port}`
          : online
            ? `${t('warm')} ${upstream.freeSockets}/${upstream.warmConnections} · ${upstream.firstByte?.p50Ms ?? '-'}ms`
            : t('offline')
      const detail = publicBest !== null
        ? `公开节点自动更新: ${publicState.auto ? 'on' : 'off'}\n最近刷新: ${publicState.lastRefresh ?? '-'}\n最快: ${publicBest.remark}\n${publicBest.protocol} ${publicBest.address}:${publicBest.port}\nTCP ${publicBest.tcpMs ?? '-'}ms / TLS ${publicBest.tlsMs ?? '-'}ms`
        : v2Active !== null
          ? `v2rayN: ${v2Active.remarks}\n${v2Active.address}:${v2Active.port} · ${v2Active.network}/${v2Active.streamSecurity}\nsockopt: ${v2rayN.optimized ? 'on' : 'off'}`
          : upstream === undefined
            ? t('detail')
            : `${upstream.origin} → ${upstream.localUrl}\n${t('warm')}: ${upstream.freeSockets}/${upstream.warmConnections}\nTTFB p50: ${upstream.firstByte?.p50Ms ?? '-'}ms\np95: ${upstream.firstByte?.p95Ms ?? '-'}ms`

      return h('div', { className: 'nt-pill', role: 'status', title: detail },
        h('span', { className: 'nt-dot', 'data-on': online ? 'true' : 'false', 'aria-hidden': true }),
        h('span', null, t('label')),
        h('span', { className: 'nt-meta' }, label),
      )
    }

    const BASE_API = 'http://127.0.0.1:3219/__node_tune__'
    const OWN_API = `${BASE_API}/own-nodes`
    const SETTINGS_API = `${BASE_API}/settings`
    const SUBSCRIPTIONS_API = `${BASE_API}/subscriptions`

    async function requestJson(url, options = {}) {
      const response = await fetch(url, options)
      const value = await response.json().catch(() => ({}))
      if (!response.ok || value.ok === false) throw new Error(value.error ?? `HTTP ${response.status}`)
      return value
    }

    function NodeTuneSettingsPage(props) {
      const t = typeof props.t === 'function' ? props.t : key => key
      const [text, setText] = React.useState('')
      const [data, setData] = React.useState({ nodes: [], count: 0 })
      const [settings, setSettings] = React.useState(null)
      const [probeResults, setProbeResults] = React.useState([])
      const [publicIntervalMinutes, setPublicIntervalMinutes] = React.useState(30)
      const [subscriptionIntervalMinutes, setSubscriptionIntervalMinutes] = React.useState(30)
      const [newSourceLabel, setNewSourceLabel] = React.useState('')
      const [newSourceUrl, setNewSourceUrl] = React.useState('')
      const [newSubName, setNewSubName] = React.useState('')
      const [newSubUrl, setNewSubUrl] = React.useState('')
      const [newSubAuto, setNewSubAuto] = React.useState(true)
      const [busy, setBusy] = React.useState(false)
      const [message, setMessage] = React.useState('')

      const load = async () => {
        try {
          const [own, config] = await Promise.all([
            requestJson(OWN_API, { cache: 'no-store' }),
            requestJson(SETTINGS_API, { cache: 'no-store' }),
          ])
          setData(own)
          setSettings(config)
          setPublicIntervalMinutes(Math.max(1, Math.round((config.publicNodes?.intervalMs ?? 1800000) / 60000)))
          setSubscriptionIntervalMinutes(Math.max(1, Math.round((config.subscriptions?.intervalMs ?? 1800000) / 60000)))
        } catch {
          setMessage('无法连接本机 Node Turbo 中继')
        }
      }

      React.useEffect(() => { load() }, [])

      const savePublic = async patch => {
        setBusy(true)
        setMessage('')
        try {
          const result = await requestJson(SETTINGS_API, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ publicNodes: patch }),
          })
          setSettings(result)
          setMessage('公开节点设置已保存')
        } catch (error) {
          setMessage(`保存失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const saveSubscriptions = async patch => {
        setBusy(true)
        setMessage('')
        try {
          const result = await requestJson(SETTINGS_API, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ subscriptions: patch }),
          })
          setSettings(result)
          setMessage('订阅设置已保存')
        } catch (error) {
          setMessage(`保存失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const importNodes = async () => {
        if (text.trim() === '') {
          setMessage('请先粘贴节点链接或订阅内容')
          return
        }
        setBusy(true)
        setMessage('')
        try {
          const result = await requestJson(OWN_API, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ text }),
          })
          setData(result)
          setText('')
          setMessage(`导入 ${result.imported} 条，新增 ${result.added} 条，共 ${result.total} 条`)
        } catch (error) {
          setMessage(`导入失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const probeNodes = async () => {
        setBusy(true)
        setMessage('')
        try {
          const result = await requestJson(`${OWN_API}/probe`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ samples: 1, timeoutMs: 2500 }),
          })
          setProbeResults(result.results ?? [])
          await load()
          setMessage(`已探测 ${result.count} 个节点，按握手延迟排名`)
        } catch (error) {
          setMessage(`探测失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const clearNodes = async () => {
        setBusy(true)
        setMessage('')
        try {
          const result = await requestJson(OWN_API, { method: 'DELETE' })
          setData(result)
          setProbeResults([])
          setMessage('已清空我的节点')
        } catch (error) {
          setMessage(`清空失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const addSource = async () => {
        const url = newSourceUrl.trim()
        if (!/^https?:\/\//i.test(url)) {
          setMessage('公开节点源必须是 http(s) URL')
          return
        }
        const sources = [...(settings?.publicNodes?.sources ?? []), {
          id: `custom-${Date.now()}`,
          label: newSourceLabel.trim() || url,
          url,
        }]
        await savePublic({ sources })
        setNewSourceLabel('')
        setNewSourceUrl('')
      }

      const removeSource = async id => {
        const sources = (settings?.publicNodes?.sources ?? []).filter(source => source.id !== id)
        await savePublic({ sources })
      }

      const refreshPublic = async () => {
        setBusy(true)
        setMessage('')
        try {
          const result = await requestJson(`${BASE_API}/public-refresh`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
          await load()
          setMessage(result.ok ? `公开节点已刷新，找到 ${result.alive ?? 0} 个可用节点` : `刷新完成：${result.error ?? '没有可用节点'}`)
        } catch (error) {
          setMessage(`刷新失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const addSubscription = async () => {
        if (!/^https?:\/\//i.test(newSubUrl.trim())) {
          setMessage('订阅地址必须是 http(s) URL')
          return
        }
        setBusy(true)
        setMessage('')
        try {
          await requestJson(SUBSCRIPTIONS_API, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ name: newSubName.trim() || newSubUrl.trim(), url: newSubUrl.trim(), autoUpdate: newSubAuto }),
          })
          await load()
          setNewSubName('')
          setNewSubUrl('')
          setMessage('订阅已添加并更新')
        } catch (error) {
          setMessage(`添加订阅失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const updateSubscription = async id => {
        setBusy(true)
        setMessage('')
        try {
          await requestJson(`${SUBSCRIPTIONS_API}/${encodeURIComponent(id)}/update`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
          await load()
          setMessage('订阅已更新')
        } catch (error) {
          setMessage(`更新订阅失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const removeSubscription = async id => {
        setBusy(true)
        setMessage('')
        try {
          await requestJson(`${SUBSCRIPTIONS_API}/${encodeURIComponent(id)}`, { method: 'DELETE' })
          await load()
          setMessage('订阅已删除')
        } catch (error) {
          setMessage(`删除订阅失败：${error instanceof Error ? error.message : String(error)}`)
        } finally {
          setBusy(false)
        }
      }

      const toggleSubscriptionAuto = async (id, checked) => {
        try {
          await requestJson(`${SUBSCRIPTIONS_API}/${encodeURIComponent(id)}/auto`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ autoUpdate: checked }),
          })
          await load()
        } catch (error) {
          setMessage(`更新订阅开关失败：${error instanceof Error ? error.message : String(error)}`)
        }
      }

      const publicSettings = settings?.publicNodes ?? { auto: true, intervalMs: 1800000, sources: [] }
      const subscriptionSettings = settings?.subscriptions ?? { auto: true, intervalMs: 1800000, items: [] }
      const shownNodes = probeResults.length > 0 ? probeResults : data.nodes

      return h('section', { className: 'nt-settings' },
        h('h2', null, '节点设置'),
        h('p', null, '公开节点自动更新、公开源、订阅和自有节点都在这里管理；不会读取或修改你的 VPN 客户端配置。'),

        h('h3', null, '公开节点'),
        h('div', { className: 'nt-settings-row' },
          h('label', { className: 'nt-settings-check' },
            h('input', {
              type: 'checkbox',
              checked: publicSettings.auto,
              onChange: event => savePublic({ auto: event.target.checked }),
            }),
            ' 自动更新公开节点',
          ),
          h('label', { className: 'nt-settings-check' },
            '间隔 ',
            h('input', {
              type: 'number',
              min: 1,
              value: publicIntervalMinutes,
              onChange: event => setPublicIntervalMinutes(event.target.value),
              style: { width: '64px' },
            }),
            ' 分钟',
          ),
          h('button', { type: 'button', onClick: () => savePublic({ intervalMs: Number(publicIntervalMinutes) * 60000 }), disabled: busy }, '保存间隔'),
          h('button', { type: 'button', onClick: refreshPublic, disabled: busy }, '立即刷新'),
        ),
        h('p', null, '公开节点源（可添加任意 GitHub raw / CDN / HTTP 订阅地址）：'),
        h('div', { className: 'nt-settings-row' },
          h('input', { type: 'text', value: newSourceLabel, placeholder: '名称（可选）', onChange: event => setNewSourceLabel(event.target.value) }),
          h('input', { type: 'text', value: newSourceUrl, placeholder: 'https://...', onChange: event => setNewSourceUrl(event.target.value), style: { flex: '1 1 320px' } }),
          h('button', { type: 'button', onClick: addSource, disabled: busy }, '添加源'),
        ),
        publicSettings.sources.length > 0
          ? h('ul', { className: 'nt-settings-list' }, publicSettings.sources.map(source => h('li', { className: 'nt-settings-node', key: source.id },
            h('strong', null, source.label),
            h('span', null, source.url),
            h('button', { type: 'button', onClick: () => removeSource(source.id), disabled: busy }, '移除'),
          )))
          : h('p', null, '还没有公开节点源；可添加 GitHub raw 或 CDN 地址。'),

        h('h3', null, '订阅'),
        h('div', { className: 'nt-settings-row' },
          h('label', { className: 'nt-settings-check' },
            h('input', {
              type: 'checkbox',
              checked: subscriptionSettings.auto,
              onChange: event => saveSubscriptions({ auto: event.target.checked }),
            }),
            ' 自动更新订阅',
          ),
          h('label', { className: 'nt-settings-check' },
            '间隔 ',
            h('input', {
              type: 'number',
              min: 1,
              value: subscriptionIntervalMinutes,
              onChange: event => setSubscriptionIntervalMinutes(event.target.value),
              style: { width: '64px' },
            }),
            ' 分钟',
          ),
          h('button', { type: 'button', onClick: () => saveSubscriptions({ intervalMs: Number(subscriptionIntervalMinutes) * 60000 }), disabled: busy }, '保存间隔'),
        ),
        h('div', { className: 'nt-settings-row' },
          h('input', { type: 'text', value: newSubName, placeholder: '订阅名称（可选）', onChange: event => setNewSubName(event.target.value) }),
          h('input', { type: 'text', value: newSubUrl, placeholder: 'https://... 订阅地址', onChange: event => setNewSubUrl(event.target.value), style: { flex: '1 1 320px' } }),
          h('label', { className: 'nt-settings-check' },
            h('input', { type: 'checkbox', checked: newSubAuto, onChange: event => setNewSubAuto(event.target.checked) }),
            ' 自动更新',
          ),
          h('button', { type: 'button', onClick: addSubscription, disabled: busy }, '添加订阅'),
        ),
        subscriptionSettings.items.length > 0
          ? h('ul', { className: 'nt-settings-list' }, subscriptionSettings.items.map(item => h('li', { className: 'nt-settings-node', key: item.id },
            h('strong', null, item.name),
            h('span', null, `${item.nodeCount ?? 0} 个节点${item.lastError ? ` · ${item.lastError}` : ''}`),
            h('label', { className: 'nt-settings-check' },
              h('input', { type: 'checkbox', checked: item.autoUpdate, onChange: event => toggleSubscriptionAuto(item.id, event.target.checked) }),
              ' 自动',
            ),
            h('button', { type: 'button', onClick: () => updateSubscription(item.id), disabled: busy }, '更新'),
            h('button', { type: 'button', onClick: () => removeSubscription(item.id), disabled: busy }, '删除'),
          )))
          : h('p', null, '还没有订阅；添加订阅地址后会自动拉取节点。'),

        h('h3', null, '我的节点'),
        h('p', null, '粘贴 vmess / vless / trojan / ss 链接，或 Base64 订阅内容。'),
        h('textarea', {
          value: text,
          onChange: event => setText(event.target.value),
          placeholder: 'vmess://...\nvless://...\n或粘贴 Base64 订阅',
          spellCheck: false,
        }),
        h('div', { className: 'nt-settings-row' },
          h('button', { type: 'button', onClick: importNodes, disabled: busy }, busy ? '处理中…' : '导入节点'),
          h('button', { type: 'button', onClick: probeNodes, disabled: busy || data.count === 0 }, '测速并排名'),
          h('button', { type: 'button', onClick: clearNodes, disabled: busy || data.count === 0 }, '清空'),
          h('span', { className: 'nt-settings-message' }, message),
        ),
        h('p', null, `已导入 ${data.count ?? 0} 个节点${data.file ? ` · ${data.file}` : ''}`),
        shownNodes && shownNodes.length > 0
          ? h('ul', { className: 'nt-settings-list' }, shownNodes.map(node => h('li', { className: 'nt-settings-node', key: node.id },
            h('strong', null, node.remark || '(无备注)'),
            h('span', null, `${node.protocol} ${node.address}:${node.port}`),
            h('span', null, node.tcpMs === undefined || node.tcpMs === null ? '' : `TCP ${node.tcpMs}ms${node.tlsMs ? ` / TLS ${node.tlsMs}ms` : ''}`),
          )))
          : null,
      )
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, { en: EN, zh: ZH }))
        ctx.effect(() => {
          const style = document.createElement('style')
          style.dataset.plugin = '@local/dsh-node-tune'
          style.textContent = CSS
          document.head.appendChild(style)
          return () => { style.remove() }
        })
        ctx.slots.inject('conversation.composer.dock', () => ctx.slots.register({
          name: 'conversation.composer.dock',
          id: 'node-tune',
          order: 80,
          locale: NS,
        }, NodeTunePill))
        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'node-tune-import',
          order: 90,
          label: () => '节点导入',
        }, NodeTuneSettingsPage))
      },
    }
  },
})
