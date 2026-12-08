#!/usr/bin/env bash
# Node Turbo — US model server tuning script.
#
# Run on a Linux VPS that you control and that serves the OpenAI-compatible
# endpoint. It enables BBR + fq, enlarges TCP buffers, turns on Fast Open and
# MTU probing, and prints the active values. Every change is written to a
# timestamped sysctl backup first.
#
# Usage:
#   sudo bash tune-us-server.sh
#   sudo bash tune-us-server.sh --dry-run
#
# This script does not touch application credentials or model data.

set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "run as root (sudo bash $0)" >&2
  exit 1
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/etc/sysctl.d/99-node-turbo.backup.${STAMP}"
TARGET="/etc/sysctl.d/99-node-turbo.conf"

echo "== Node Turbo server tune =="
echo "kernel: $(uname -r)"

if [[ "${DRY_RUN}" -eq 0 ]]; then
  sysctl -a > "${BACKUP}" 2>/dev/null || true
  echo "backup: ${BACKUP}"
fi

cat > "${TARGET}" <<'EOF'
# Node Turbo: BBR + fq for long-haul TCP, larger buffers for high BDP.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 134217728
net.core.wmem_max = 134217728
net.ipv4.tcp_rmem = 4096 87380 134217728
net.ipv4.tcp_wmem = 4096 65536 134217728
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_mtu_probing = 1
net.ipv4.ip_local_port_range = 10000 65000
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 8192
fs.file-max = 1048576
EOF

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "--- would write ${TARGET} ---"
  cat "${TARGET}"
  exit 0
fi

sysctl --system >/dev/null
echo "--- active values ---"
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc \
  net.ipv4.tcp_fastopen net.ipv4.tcp_mtu_probing net.core.rmem_max net.core.wmem_max

echo
echo "Reverse proxy checklist (nginx example):"
cat <<'EOF'
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_cache shared:SSL:50m;
  ssl_session_timeout 1d;
  ssl_session_tickets on;
  ssl_stapling on;
  ssl_stapling_verify on;
  http2 on;
  keepalive_timeout 65;
  # For SSE / streamed completions:
  proxy_buffering off;
  proxy_cache off;
  proxy_read_timeout 3600s;
  proxy_send_timeout 3600s;
EOF

echo
echo "Rollback:"
echo "  sudo rm -f ${TARGET}"
echo "  sudo sysctl --system"
echo "  # or restore selected values from ${BACKUP}"
