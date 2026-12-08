# Testing Node Turbo

This document uses placeholders so it can be published without exposing any local machine details.

## Prerequisites

- DSH with a compatible profile.
- Node.js 22+ for local smoke scripts.
- Optional: a local `v2rayN` installation for the v2rayN tools.
- Optional: a local Xray core for end-to-end proxy checks.

## Model relay

Configure an OpenAI-compatible origin in `cordis.patch.yml`:

```yaml
upstreams:
  - origin: https://api.example.com
    port: 3219
    apiBase: /v1
```

Then verify:

```powershell
curl.exe http://127.0.0.1:3219/__node_tune__/status
```

Expected: `listening: true`, `freeSockets` reflecting the configured warm pool.

## Public nodes

1. Open **Settings → 节点导入**.
2. Add the public source URLs you want to use.
3. Click **立即刷新**.
4. Inspect the generated files under `~/.dsh/node-tune/exports/`.

The source URLs must be reachable from the DSH host. Public feeds are volatile; probe again before use.

## Subscriptions

1. Add an http(s) subscription URL.
2. Click **更新**.
3. Toggle auto-update per subscription or globally.
4. Set the update interval in minutes.

Subscription metadata is stored in `~/.dsh/node-tune/subscriptions.json`; parsed nodes are merged into the own-node store.

## Custom nodes

Paste one or more v2ray links or Base64 subscription content into **我的节点**, click **导入节点**, then **测速并排名**.

## Expected behavior

- No private paths, credentials, node addresses, or personal remarks are required by the plugin.
- All node sources are user-configurable.
- The settings page only calls the local loopback relay.
