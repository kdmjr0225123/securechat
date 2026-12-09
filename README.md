# SecureChat: Secure Multi-Group Chat Server (C++17)

Repo: https://github.com/kdmjr0225123/securechat

A group chat server with a custom binary RPC protocol, TLS, Argon2id logins,
per-group roles, HMAC-protected frames with replay protection, rate limiting,
a two-level scheduler, an LRU+TTL cache, a separate unprivileged log service,
and an AI assistant (mock backend for tests, libcurl Vertex AI client for live mode).

**Status: final delivery (Dec 9, 2026).**
- [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md) / `docs/Final_Report.pdf`: results, benchmarks, AI disclosure
- [`docs/DESIGN.md`](docs/DESIGN.md) (v3.0)
- [`docs/WEEK2_PROGRESS_REPORT.md`](docs/WEEK2_PROGRESS_REPORT.md)
- [`docs/WEEK1_PROGRESS_REPORT.md`](docs/WEEK1_PROGRESS_REPORT.md)

## Build

```bash
# Ubuntu / WSL2
sudo apt install g++ cmake pkg-config libssl-dev libsodium-dev libcurl4-openssl-dev nlohmann-json3-dev

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# sanitizer builds
cmake -S . -B build-asan -DENABLE_ASAN=ON && cmake --build build-asan -j
cmake -S . -B build-tsan -DENABLE_TSAN=ON && cmake --build build-tsan -j
```

## First-time setup

```bash
scripts/gen_cert.sh                           # certs/server.crt (public) + certs/server.key (private, 600)
./build/chat_admin adduser users.db alice     # prompts for a password (8+ chars), stores an Argon2id hash
./build/chat_admin adduser users.db bob
```

## Run

```bash
# 1) log service: separate process, owns the log directory (0700) and files (0600)
./build/log_service --dir logs --socket /tmp/securechat-log.sock &

# 2) chat server (TLS on by default, using certs/server.crt + certs/server.key)
./build/chat_server --port 9000 --users users.db --data-dir data --log-socket /tmp/securechat-log.sock

# 3) clients (pin the server's certificate)
./build/chat_client --user alice --port 9000 --ca certs/server.crt
```

Client commands:
- `/list`, `/create <name>`, `/join <id>`, `/switch <id>`, `/leave <id>`, `/quit`
- `/role <user> <banned|muted|member|moderator|owner>`
- `@bot <question>` asks the assistant; the answer is posted to the group.
- `/summarize` sends a summary of the group only to you.
- Any other line is sent to the current group.

The password comes from `$CHAT_PASSWORD`, or is prompted with echo off.

**Privilege separation.**
- If either process starts as root, it drops to `--run-as` (default `nobody` for the chat server) right after it binds its sockets and reads the TLS key.
- In a real deployment the log service runs as its own user, for example `sudo -u securechat-log ./build/log_service --socket-mode 0660`.
- The chat server's account is in the socket's group. It can send log events but has no write access to the log files.

**Useful flags.**
- `--sched single` runs the one-FIFO baseline for comparison.
- `--mock-delay 200:800` sets the mock bot's delay.
- `--no-tls` runs plaintext, only for the before/after packet capture.
- Fault injection: `--test-drop-proc 5 --test-drop-count 1`; `--mock-timeout 300` makes slow mock replies fail like an upstream timeout.

**Live Vertex AI.** Mock mode is the default. For live mode:
```bash
gcloud auth application-default login        # or run on a GCP VM with a service account attached
export VERTEX_PROJECT=... VERTEX_LOCATION=... VERTEX_MODEL=...   # instructor's project, region, model
./build/chat_server ... --llm vertex          # or: scripts/live_vertex_smoke.sh (one small run)
```
Set a budget alert on the project first. No key file is needed, and `*.json` keys are git-ignored.

## Test

```bash
cd build && ctest --output-on-failure      # 7 suites (85 cases) + bot_test fault-injection harness
cd .. && tests/run_attack_lab.sh           # attacks against a live server, plus the log evidence for each
tests/run_demo.sh 4                        # log service + server + 4 scripted bots over TLS
./build/sched_bench && python3 tools/plot_sched.py   # flood experiment -> docs/bench/
./build/bot_test --clients 50 --seconds 10           # 50 random clients + faults; checks exactly-once delivery
./build/perf_bench && python3 tools/plot_final.py    # Step 9 benchmarks -> docs/bench/final/
```

To decode the packet captures in Wireshark, load `tools/securechat.lua`:
- `docs/week1_rpc_capture.pcap`: plaintext, before TLS.
- `docs/week2_tls_capture.pcap`: TLS 1.3, after.

## Layout

```
include/chat/  protocol marshal net transport security rpc rpc_client rpc_server chat_client
               server scheduler cache rate_limit audit user_store llm thread_pool ring_buffer logger
src/           implementations + chat_server, chat_client, log_service, chat_admin, echo_server, frame_dump
tests/         unit + integration suites, attacker.cpp, sched_bench.cpp, run_demo.sh, run_attack_lab.sh
scripts/       gen_cert.sh
tools/         securechat.lua (Wireshark), plot_sched.py
docs/          DESIGN.md, weekly reports (md + pdf), captures, bench/, attack_lab_output.txt
```

## Why these files are git-ignored

`.gitignore` excludes the following:

- **`*.json` and `.env`**: Step 7 uses a Google Cloud service account. Its JSON key is a long-lived credential. Git history is permanent, and pushed repos get scanned for keys within minutes. We use `gcloud auth application-default login`, so no key file exists. If one ever must exist, it lives outside the repo with mode `0600`.
- **`certs/*.key`**: the TLS private key. Anyone who has it can impersonate the server. Every machine generates its own with `scripts/gen_cert.sh`.
- **`users.db`**: password hashes. These are salted Argon2id, but still not for publishing.
- **`data/` and `logs/`**: runtime state and audit logs.
- **`build*/`**: generated output.
