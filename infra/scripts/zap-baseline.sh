#!/usr/bin/env bash
# ==============================================================================
# SentinelAPI — Non-Destructive OWASP ZAP Baseline API Scan Wrapper
# Usage: ./infra/scripts/zap-baseline.sh [TARGET_URL]
# ==============================================================================
set -euo pipefail

TARGET_URL="${1:-http://backend:8000/openapi.json}"
REPORT_DIR="$(pwd)/reports_out"
mkdir -p "${REPORT_DIR}"

echo "[SentinelAPI] Running passive/safe OWASP ZAP API baseline check against ${TARGET_URL}..."
docker run --rm \
  --network sentinelapi_sentinel_net \
  -v "${REPORT_DIR}:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py -t "${TARGET_URL}" -f openapi -S -r zap-baseline-report.html -J zap-baseline-report.json

echo "[SentinelAPI] ZAP baseline report written to ${REPORT_DIR}/zap-baseline-report.html"
