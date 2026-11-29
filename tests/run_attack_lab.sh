#!/usr/bin/env bash
# Attack lab: start the log service and a hardened server, run
# build/attacker against it, then show the log evidence for each attack.
#
#   tests/run_attack_lab.sh [PORT]
set -euo pipefail
PORT=${1:-9666}
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/build"
WORK="$(mktemp -d)"
SOCK="$WORK/log.sock"
TTL=3
cleanup() { kill -INT "${SERVER_PID:-}" 2>/dev/null || true; sleep 0.5; kill -INT "${LOG_PID:-}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT

"$ROOT/scripts/gen_cert.sh" "$WORK/certs" >/dev/null
for u in owner mallory victim; do echo "pw-$u" | "$BIN/chat_admin" adduser "$WORK/users.db" "$u" 2>/dev/null; done

"$BIN/log_service" --dir "$WORK/logs" --socket "$SOCK" >"$WORK/log_service.out" 2>&1 &
LOG_PID=$!
sleep 0.3
"$BIN/chat_server" --port "$PORT" --cert "$WORK/certs/server.crt" --key "$WORK/certs/server.key" \
  --users "$WORK/users.db" --log-socket "$SOCK" --session-ttl $TTL --lockout 5 --lockout-secs 30 \
  --msg-rate 5 --msg-burst 10 >"$WORK/server.out" 2>&1 &
SERVER_PID=$!
sleep 0.6

set +e
"$BIN/attacker" --port "$PORT" --ca "$WORK/certs/server.crt" --session-ttl $TTL
RC=$?
set -e
sleep 0.5
kill -INT $SERVER_PID; wait $SERVER_PID 2>/dev/null || true; SERVER_PID=
sleep 0.3
kill -INT $LOG_PID; wait $LOG_PID 2>/dev/null || true; LOG_PID=

LOG="$WORK/logs/chat.log"
echo
echo "================ log evidence (written by the separate log_service process) ================"
show() {  # attack-id  label  line-regex
  local n; n=$(grep -cE "$3" "$LOG" || true)
  printf "  %-3s %-26s %3s event(s)  e.g. " "$1" "$2" "$n"
  grep -m1 -E "$3" "$LOG" | sed -E 's/^[0-9T:.-]+Z //' | cut -c1-120 || echo "(none)"
}
show 1 "oversized frame"        "action=malformed_frame detail=TOO_LARGE"
show 2 "malformed frames"       "action=malformed_frame detail=BAD_(MAGIC|VERSION|TYPE|FLAGS)"
show 3a "replay (verbatim)"     "action=replay_rejected "
show 3b "replay (tampered/x-session)" "action=mac_invalid "
show 4a "forged token"          "action=token_invalid "
show 4b "expired token"         "action=session_expired "
show 5 "banned user"            "action=acl_denied "
show 6a "brute force: failures" "action=login_failed detail=user=victim"
show 6b "brute force: lockout"  "action=login_lockout "
show 6c "brute force: refused"  "action=login_locked "
show 7 "flood"                  "action=rate_limited "
show 8 "plaintext client"       "action=tls_handshake_failed "
echo
echo "  passwords in log:   $(grep -c 'pw-' "$LOG" || true)  (must be 0)"
echo "  log dir / file mode: $(stat -c %a "$WORK/logs") / $(stat -c %a "$LOG")"
echo "  full log: $LOG"
exit $RC
