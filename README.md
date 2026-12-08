# Node Turbo

Node Turbo is a DeepSeek Harness (DSH) plugin for managing network nodes and model-endpoint connectivity:

- **Model-link relay** — keeps a small pool of TLS/TCP sockets warm to an OpenAI-compatible endpoint, with a loopback relay and optional automatic request rewrite.
- **v2rayN diagnostics** — reads a local v2rayN installation, lists profiles, probes TCP/TLS handshakes, and applies safe Xray transport tuning with backups.
- **Public GitHub nodes** — fetches public GitHub-hosted v2ray/Clash feeds, parses vmess/vless/trojan/shadowsocks/hysteria2 links, probes them, and caches the fastest working candidate.
- **Subscriptions** — imports http(s) or Base64 subscriptions, updates them manually or on a schedule, and supports per-subscription and global auto-update toggles.
- **Custom nodes** — imports your own links or Base64 subscriptions from the DSH settings page and ranks them.

## Settings

Open **Settings → 节点导入**:

- **公开节点**: enable/disable automatic refresh, set the interval, add/remove public source URLs, and refresh immediately.
- **订阅**: add a subscription, update it, toggle per-subscription auto-update, set the global subscription interval, or delete it.
- **我的节点**: paste `vmess://`, `vless://`, `trojan://`, `ss://` links or Base64 subscription content, probe/rank, and clear.

Local data is stored under:

```text
~/.dsh/node-tune/own-nodes.json
~/.dsh/node-tune/subscriptions.json
~/.dsh/node-tune/public-settings.json
~/.dsh/node-tune/public-cache.json
~/.dsh/node-tune/exports/
```

## Install

This directory is a local DSH bundle. Install it with one of:

- **Plugins → Add plugin** and select this directory.
- `plugin_manager` `install_bundle` with this directory as `target`.

The default model relay listens on `127.0.0.1:3219` and is disabled for unknown origins. Configure your own upstream:

```yaml
- insert:
    - id: node-tune
      name: '@local/dsh-node-tune'
      config:
        upstreams:
          - origin: https://api.example.com
            port: 3219
            apiBase: /v1
        warmConnections: 4
        warmIntervalMs: 15000
        requestTimeoutMs: 300000
        interceptFetch: true
        v2rayN:
          path: ""
        publicNodes:
          auto: true
          intervalMs: 1800000
          probeMaxNodes: 40
          probeSamples: 1
          probeTimeoutMs: 2500
```

## Public feeds

The plugin ships with public GitHub-hosted feeds including:

- [0xRadikal/Free-v2ray-Configs](https://github.com/0xRadikal/Free-v2ray-Configs)
- [MahdiBland/V2RayAggregator](https://github.com/mahdibland/V2RayAggregator)
- [pawdroid/Free-servers](https://github.com/pawdroid/Free-servers)
- [ermaozi/get_subscribe](https://github.com/ermaozi/get_subscribe)
- [Au1rxx/free-vpn-subscriptions](https://github.com/Au1rxx/free-vpn-subscriptions)

`raw.githubusercontent.com` may be blocked or slow on some networks; `gh-proxy.com` and jsDelivr mirrors are used as fallbacks.

Public nodes are shared, untrusted, and short-lived. Use them only for disposable connectivity tests; do not send credentials, private data, or account traffic through them.

## Tools

v2rayN: `v2rayn_status`, `v2rayn_list`, `v2rayn_probe`, `v2rayn_optimize`, `v2rayn_switch`.

Public nodes: `public_nodes_sources`, `public_nodes_status`, `public_nodes_refresh`, `public_nodes_best`, `public_nodes_fetch`, `public_nodes_probe`, `public_nodes_export`.

Own nodes: `own_nodes_list`, `own_nodes_import`, `own_nodes_probe`, `own_nodes_best`.

Model link: `node_tune_status`, `node_tune_probe`, `node_tune_advice`.

## Safety

- The relay listens on loopback only and does not log request bodies or Authorization headers.
- The settings page does not read or modify your VPN client's configuration.
- Public nodes are untrusted shared infrastructure; they are intended for disposable reachability tests, not private traffic.
- `scripts/tune-us-server.sh` is for a Linux server you control; it creates a sysctl backup before applying changes and includes rollback instructions.

## Development

See [`docs/DETAIL.md`](docs/DETAIL.md) and [`docs/TESTING.md`](docs/TESTING.md).

当然AI中转站 [www.dangransoft.com](http://www.dangransoft.com) deepseekV4.1flash 0.07倍率
