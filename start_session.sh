#!/usr/bin/env bash
# Start a fresh live NIDS session from the terminal.
# Usage:
#   ./start_session.sh              # 300 packets, 30% attack ratio (default)
#   ./start_session.sh 500          # 500 packets
#   ./start_session.sh 500 0.40     # 500 packets, 40% attack ratio

set -euo pipefail
cd "$(dirname "$0")"

PACKETS="${1:-300}"
RATIO="${2:-0.30}"

mkdir -p rules logs alerts reports
if [[ ! -f rules/custom.rules && -f custom.rules ]]; then
  cp custom.rules rules/custom.rules
fi

echo "Starting live NIDS session (${PACKETS} packets, ${RATIO} attack ratio)..."
python3 nids_engine.py "$PACKETS" "$RATIO"

echo ""
echo "Session complete. Open the report:"
echo "  open nids_report.html"
