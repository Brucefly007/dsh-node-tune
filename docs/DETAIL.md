# Node Turbo

## Overview

Node Turbo is a DSH Host + Client bundle for model-link and node management.

### Model-link relay

- loopback reverse proxy on `127.0.0.1:3219`;
- optional warm TLS/TCP socket pool to a configured OpenAI-compatible origin;
- streaming SSE forwarding with request headers preserved;
- `globalThis.fetch` intercept for configured origins only, restored on unload.

### v2rayN diagnostics

- reads a v2rayN installation configured via `v2rayN.path` or auto-detected under the user's home directory;
- probes TCP/TLS latency and ranks profiles;
- applies `tcpFastOpen`, `tcpNoDelay`, `tcpKeepAlive`, `tcpUserTimeout`, TLS 1.3, and Vision-safe mux settings with timestamped backups;
- switches `guiNConfig.json` to a selected profile by `IndexId`.

### Public GitHub nodes

- fetches public GitHub / CDN feeds;
- parses vmess, vless, trojan, shadowsocks, and hysteria2 links plus Clash YAML proxy entries;
- deduplicates and ranks entries by TCP/TLS handshake latency;
- caches the fastest candidate and exports `public-nodes-best.txt` / `public-nodes-top10.txt`.

### Subscriptions and custom nodes

- add http(s) or Base64 subscriptions;
- update one subscription or all subscriptions;
- per-subscription and global auto-update switches with configurable interval;
- import custom links or Base64 subscriptions from the settings page.

## Settings page

The Client plugin registers a `settings.section` entry named `node-tune-import`.

- **公开节点**: auto-refresh on/off, interval, source URLs, manual refresh.
- **订阅**: add/update/delete subscriptions and configure auto-update.
- **我的节点**: import, probe, rank, and clear custom nodes.

All local state is stored under `~/.dsh/node-tune/`; no data is sent to a remote service by the settings UI.

## Configuration

The bundle default config lives in `cordis.patch.yml`. Replace `https://api.example.com` with your own OpenAI-compatible origin before enabling the model relay.

## Verification

See [`docs/TESTING.md`](docs/TESTING.md) for the generic verification procedure. Public nodes are untrusted and should not be used for credentials or private traffic.
