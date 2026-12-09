#!/usr/bin/env bash
# One small live Vertex AI run (Step 9: "one small live run"). Requires:
#   * a GCP project with the Vertex AI API enabled and a budget alert set
#   * credentials: gcloud auth application-default login (preferred), a VM
#     service account, or VERTEX_ACCESS_TOKEN=$(gcloud auth print-access-token)
#   * VERTEX_PROJECT, VERTEX_LOCATION, VERTEX_MODEL (the instructor's model/region)
# Starts the server in live mode, asks 3 questions (one repeated => cache hit),
# prints the server's vertex stats line (calls, retries, tokens in/out).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${VERTEX_PROJECT:?set VERTEX_PROJECT}" "${VERTEX_LOCATION:?set VERTEX_LOCATION}" "${VERTEX_MODEL:?set VERTEX_MODEL}"
BUILD=${BUILD:-build}
WORK=$(mktemp -d)
trap 'kill $SRV 2>/dev/null || true; rm -rf "$WORK"' EXIT
scripts/gen_cert.sh "$WORK/certs" >/dev/null
echo "pw-alice-live" | "$BUILD/chat_admin" adduser "$WORK/users.db" alice >/dev/null
"$BUILD/chat_server" --port 9443 --cert "$WORK/certs/server.crt" --key "$WORK/certs/server.key" \
  --users "$WORK/users.db" --llm vertex 2>"$WORK/server.log" &
SRV=$!
sleep 1
printf 'pw-alice-live\n/create live\n/join 1\n@bot In one sentence, what is a deadlock?\n/sleep 6000\n@bot In one sentence, what is a deadlock?\n@bot Name one CPU scheduling algorithm.\n/sleep 8000\n/quit\n' \
  | timeout 60 "$BUILD/chat_client" --user alice --host 127.0.0.1 --port 9443 --ca "$WORK/certs/server.crt" || true
kill -INT $SRV; wait $SRV || true
grep -E "vertex calls|bot cache" "$WORK/server.log" | tail -1
