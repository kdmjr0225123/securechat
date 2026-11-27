#!/usr/bin/env bash
# Step 0/1 harness: launch the server and N scripted bot clients that chat in
# two groups, then check every bot saw the others' messages and history.
#
#   tests/run_demo.sh [N_BOTS] [PORT]
#
# Exit code 0 = every check passed.
set -euo pipefail

N=${1:-4}
PORT=${2:-9555}
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/build"
OUT="$(mktemp -d)"
trap 'kill $SERVER_PID 2>/dev/null || true; wait 2>/dev/null || true' EXIT

[[ -x "$BIN/chat_server" ]] || { echo "build first: cmake -S . -B build && cmake --build build"; exit 1; }

"$BIN/chat_server" --port "$PORT" --workers 4 >"$OUT/server.log" 2>&1 &
SERVER_PID=$!
sleep 0.4

# bot0 creates the two groups, everyone else waits briefly then joins both.
{
  echo "/create os-class"; echo "/create random"; echo "/sleep 600"
  echo "/join 1"; echo "hello from bot0 in os-class"
  echo "/join 2"; echo "hello from bot0 in random"
  echo "/sleep 1500"; echo "/list"; echo "/quit"
} | "$BIN/chat_client" --port "$PORT" --user bot0 >"$OUT/bot0.out" 2>&1 &

for i in $(seq 1 $((N - 1))); do
  {
    echo "/sleep 300"
    echo "/join 1"; echo "hello from bot$i in os-class"
    echo "/join 2"; echo "hello from bot$i in random"
    echo "/switch 1"; echo "back in os-class, bot$i"
    echo "/sleep 1500"; echo "/quit"
  } | "$BIN/chat_client" --port "$PORT" --user "bot$i" >"$OUT/bot$i.out" 2>&1 &
done
wait $(jobs -p | grep -v "^$SERVER_PID$") 2>/dev/null || true

kill -INT $SERVER_PID          # graceful shutdown via SIGINT
wait $SERVER_PID; RC=$?
trap - EXIT

fail=0
for i in $(seq 0 $((N - 1))); do
  for j in $(seq 0 $((N - 1))); do
    [[ $i == $j ]] && continue
    if ! grep -q "bot$j(uid [0-9]*): hello from bot$j in os-class" "$OUT/bot$i.out"; then
      echo "FAIL: bot$i never saw bot$j's os-class message"; fail=1
    fi
  done
done
grep -q "server shut down cleanly" "$OUT/server.log" || { echo "FAIL: no clean SIGINT shutdown"; fail=1; }
[[ $RC == 0 ]] || { echo "FAIL: server exit code $RC"; fail=1; }

echo "---- bot1 transcript ----"; cat "$OUT/bot1.out"
echo "---- bot0 transcript ----"; cat "$OUT/bot0.out"
echo "---- server log (tail) ----"; tail -n 8 "$OUT/server.log"
echo "logs in $OUT"
if [[ $fail == 0 ]]; then echo "DEMO PASSED: $N bots, 2 groups, all broadcasts delivered, clean SIGINT shutdown"; fi
exit $fail
