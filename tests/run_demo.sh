#!/usr/bin/env bash
# Demo harness: log service + TLS server + N scripted bot clients chatting in
# two groups, asking the (mock) bot, then a clean SIGINT shutdown. Checks every
# bot saw every other bot's messages.
#
#   tests/run_demo.sh [N_BOTS] [PORT]
set -euo pipefail

N=${1:-4}
PORT=${2:-9555}
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/build"
OUT="$(mktemp -d)"
SERVER_PID=; LOG_PID=
trap 'kill $SERVER_PID $LOG_PID 2>/dev/null || true; wait 2>/dev/null || true' EXIT

[[ -x "$BIN/chat_server" ]] || { echo "build first: cmake -S . -B build && cmake --build build"; exit 1; }

"$ROOT/scripts/gen_cert.sh" "$OUT/certs" >/dev/null
for i in $(seq 0 $((N - 1))); do echo "demo-pass-bot$i" | "$BIN/chat_admin" adduser "$OUT/users.db" "bot$i" --fast 2>/dev/null; done

"$BIN/log_service" --dir "$OUT/logs" --socket "$OUT/log.sock" >"$OUT/log_service.out" 2>&1 &
LOG_PID=$!
sleep 0.3
"$BIN/chat_server" --port "$PORT" --cert "$OUT/certs/server.crt" --key "$OUT/certs/server.key" \
  --users "$OUT/users.db" --log-socket "$OUT/log.sock" --data-dir "$OUT/data" --mock-delay 150:300 \
  >"$OUT/server.log" 2>&1 &
SERVER_PID=$!
sleep 0.5

client() { CHAT_PASSWORD="demo-pass-$1" "$BIN/chat_client" --port "$PORT" --ca "$OUT/certs/server.crt" --user "$1"; }

{
  echo "/create os-class"; echo "/create random"; echo "/sleep 600"
  echo "/join 1"; echo "hello from bot0 in os-class"
  echo "/join 2"; echo "hello from bot0 in random"
  echo "/switch 1"; echo "@bot what is a deadlock?"
  echo "/sleep 1500"; echo "/summarize"; echo "/sleep 800"; echo "/list"; echo "/quit"
} | client bot0 >"$OUT/bot0.out" 2>&1 &

for i in $(seq 1 $((N - 1))); do
  {
    echo "/sleep 300"
    echo "/join 1"; echo "hello from bot$i in os-class"
    echo "/join 2"; echo "hello from bot$i in random"
    echo "/switch 1"; echo "back in os-class, bot$i"
    echo "/sleep 2500"; echo "/quit"
  } | client "bot$i" >"$OUT/bot$i.out" 2>&1 &
done
wait $(jobs -p | grep -vE "^($SERVER_PID|$LOG_PID)$") 2>/dev/null || true

kill -INT $SERVER_PID; wait $SERVER_PID; RC=$?
kill -INT $LOG_PID; wait $LOG_PID || true
trap - EXIT

fail=0
for i in $(seq 0 $((N - 1))); do
  for j in $(seq 0 $((N - 1))); do
    [[ $i == $j ]] && continue
    grep -q "bot$j(uid [0-9]*): hello from bot$j in os-class" "$OUT/bot$i.out" || { echo "FAIL: bot$i never saw bot$j"; fail=1; }
  done
done
grep -q "bot(uid 0): @bot0 \[mock\]" "$OUT/bot1.out" || { echo "FAIL: bot answer not broadcast"; fail=1; }
grep -q "(private) .*\[mock summary\]" "$OUT/bot0.out" || { echo "FAIL: no private summary"; fail=1; }
grep -q "(private)" "$OUT/bot1.out" && { echo "FAIL: summary leaked to bot1"; fail=1; }
grep -q "server shut down cleanly" "$OUT/server.log" || { echo "FAIL: no clean SIGINT shutdown"; fail=1; }
[[ $RC == 0 ]] || { echo "FAIL: server exit code $RC"; fail=1; }

echo "---- bot0 transcript ----"; cat "$OUT/bot0.out"
echo "---- log service (chat.log) ----"; cat "$OUT/logs/chat.log"
echo "---- server stats ----"; grep "stats:" "$OUT/server.log" | sed 's/^.*stats:/stats:/'
echo "logs in $OUT"
[[ $fail == 0 ]] && echo "DEMO PASSED: $N bots over TLS, 2 groups, bot answer + private summary, audit log, clean SIGINT shutdown"
exit $fail
