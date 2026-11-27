# Secure Multi-Group Chat Server (C++17)

A custom binary RPC protocol, a multi-threaded chat server, and (later weeks) a
security layer, a multilevel scheduler, and a Vertex AI group assistant.

Repo: https://github.com/kdmjr0225123/securechat (private)

**Status: Checkpoint 1 complete (Steps 0–3).** See
[`docs/WEEK1_PROGRESS_REPORT.md`](docs/WEEK1_PROGRESS_REPORT.md) and
[`docs/DESIGN.md`](docs/DESIGN.md).

## Build

```bash
# Ubuntu / WSL2
sudo apt install g++ cmake libssl-dev libsodium-dev libcurl4-openssl-dev nlohmann-json3-dev

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# sanitizer builds
cmake -S . -B build-asan -DENABLE_ASAN=ON && cmake --build build-asan -j
cmake -S . -B build-tsan -DENABLE_TSAN=ON && cmake --build build-tsan -j
```

(libssl, libsodium, libcurl and nlohmann-json are installed now but first used
in Weeks 2–3.)

## Run

```bash
./build/chat_server --port 9000 --workers 4 [--unix /tmp/chat.sock]
./build/chat_client --user alice --port 9000          # or --unix /tmp/chat.sock
./build/echo_server 9100                              # Step 0 sample
```

Client commands: `/list`, `/create <name>`, `/join <id>`, `/switch <id>`,
`/leave <id>`, `/quit`; any other line is sent to the current group.
`Ctrl-C` on the server performs a graceful shutdown.

Fault-injection flags (tests/demo only): `--test-drop-proc 5 --test-drop-count 1`
drops the first SendMessage reply after it executes; `--no-dedup` turns off
duplicate suppression to show the double-post bug.

## Test

```bash
cd build && ctest --output-on-failure    # protocol, marshalling, end-to-end RPC
cd .. && tests/run_demo.sh 4             # server + 4 scripted bots in 2 groups
./build/frame_dump                       # annotated wire bytes of one request
```

Wireshark: load `tools/securechat.lua` as a plugin, open
`docs/week1_rpc_capture.pcap`.

## Layout

```
include/chat/   protocol.h  marshal.h  net.h  rpc.h  rpc_client.h  rpc_server.h
                chat_client.h  server.h  thread_pool.h  ring_buffer.h  logger.h
src/            protocol, sockets, RPC client/server, chat server, CLI, echo
tests/          protocol_test, marshal_test, rpc_integration_test, run_demo.sh
tools/          securechat.lua (Wireshark dissector)
docs/           DESIGN.md, WEEK1_PROGRESS_REPORT.md, week1_rpc_capture.pcap
```

## Why these files are git-ignored

`.gitignore` excludes `*.json`, `.env*`, `certs/*.key`, `certs/*.pem`, and
`build/`. They exist for different reasons:

- **`*.json` / `.env`** — Step 7 uses a Google Cloud service account. Its JSON
  key is a long-lived bearer credential: anyone who gets it can call Vertex AI
  on our project's bill, and git history is forever (deleting the file in a
  later commit does not remove it from history, and pushed repos get scraped
  for keys within minutes). We prefer `gcloud auth application-default login`
  so no key file exists at all; if one must exist it lives **outside** the repo
  with mode `0600`, loaded through `GOOGLE_APPLICATION_CREDENTIALS`.
- **`certs/*.key`** — the TLS private key (Step 4c). If it leaks, anyone can
  impersonate the server or decrypt captured traffic. Each machine generates
  its own with `openssl req`.
- **`build/`** — generated output; machine-specific and large.
- **`users.db`** — the password-hash database (Step 4a); test data stays local.
