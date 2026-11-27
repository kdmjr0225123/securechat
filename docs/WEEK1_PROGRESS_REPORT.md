# Week 1 Progress Report — Infrastructure, Framing & RPC Layer

**Project:** Secure Multi-Group Chat Server with RPC, Scheduling, and an AI Assistant\
**Period:** Week 1 (November 16 – November 22, 2026) · Steps 0–3\
**Team:** Khalil Manigaulte Jr. (Student A) · Jaden Myers (Student B)\
**Repository:** https://github.com/kdmjr0225123/securechat (private)\
**Checkpoint 1 status:** **MET.** Multiple clients chat across multiple groups over our custom binary RPC, with retries and at-most-once duplicate suppression. Every check below passes, including under AddressSanitizer and ThreadSanitizer.

---

## 1. Summary

All Week 1 core objectives are complete and verified:

- The private repo has secret-safe `.gitignore` rules, and the README explains why each one exists.
- The sample thread-pool echo server builds under CMake.
- The chat server uses a `poll()` I/O thread feeding a worker pool, with shared group state under `std::shared_mutex`.
- Binary Protocol v2 has strict framing, network byte order, and validate-before-allocate checks.
- The RPC library has marshalling, client stubs, a dispatch table, timeouts with exponential backoff, and a bounded TTL duplicate-request table.

**35 automated tests pass (35/35)**, and a scripted 4-bot demo passes. We also pulled forward three items:

- local RPC over a Unix domain socket and a local-vs-network latency measurement (Step 3f)
- the `SendMessage` dedup control experiment
- sanitizer runs

## 2. Objective checklist

| # | Week 1 objective | Status | Evidence |
|---|---|---|---|
| 0.1 | Private Git repo; `.gitignore` excludes `*.json` keys, `.env`, `certs/*.key`, `build/`; README explains why | Done | `.gitignore`, `README.md` § "Why these files are git-ignored" |
| 0.2 | Toolchain: g++, cmake, libssl, libsodium, libcurl, nlohmann-json | Done | install line in README; libs are linked from Week 2 |
| 0.3 | Sample thread-pool echo server builds under CMake | Done | `src/echo_server.cpp`, target `echo_server` |
| 0.4 | `tests/` folder + script that launches the server and N bot clients | Done | `tests/run_demo.sh N` → `DEMO PASSED: 4 bots, 2 groups` |
| 1.1 | Fix the blocking-`handle_client` problem; choose and justify a thread model | Done — **option (b)** | `Server::io_loop` (poll) → `ThreadPool`; justification in DESIGN "How the server is put together" |
| 1.2 | Data structures `Group{id,name,members,history}`, `Session{fd,userId,currentGroup}` | Done | `include/chat/server.h` (`Group`, `Connection`) |
| 1.3 | Create / join / switch / leave / list groups; broadcast with timestamp, sender ID, group ID | Done | 7 RPCs; `/switch` in CLI; integration tests 1–3 |
| 1.4 | History in a fixed-size circular buffer (50), sent on join | Done | `RingBuffer<T>`; test "history … oldest dropped" |
| 1.5 | One `shared_mutex` per group (readers: history; writers: post/join) | Done | `Group::mu`; shared lock in ListGroups, unique in Send/Join/Leave |
| 1.6 | Written lock-ordering rule (deadlock-prevention deliverable) | Done | `server.h` header comment + DESIGN "Concurrency and deadlock" with proof sketch |
| 1.7 | `SIGINT` graceful shutdown; ignore `SIGPIPE` | Done | self-pipe handler; demo log "server shut down cleanly"; test "graceful shutdown" |
| 1.8 | Thread-model diagram | Done | DESIGN "How the server is put together" |
| 2.1 | Header exactly per spec (magic 0xC4A7, v2, type, req_id, proc_id, flags, seq, len, payload, MAC) | Done | `protocol.h/.cpp`; test "header layout matches spec offsets" |
| 2.2 | Serialize field by field, never `memcpy` a struct; `htons/htonl` | Done | `encode_header` / `decode_header` |
| 2.3 | `recv_exact(fd, buf, n)` | Done | `src/net.cpp`; test with dribbled socketpair writes |
| 2.4 | Validate before allocating (bad magic / version / `payload_len > 64 KB`) | Done | `decode_header`; tests assert zero allocation on a 4 GB claim |
| 2.5 | Unit tests: fragmented, truncated, oversized input | Done | `protocol_test` (11 cases) |
| 2.6 | Wireshark capture showing a message on the wire | Done | `docs/week1_rpc_capture.pcap` (318 packets) + `tools/securechat.lua` dissector; excerpt in §4 |
| 3a | Interface definition table | Done | `include/chat/rpc.h`, DESIGN "RPC layer" |
| 3b | `Writer`/`Reader` (putU32, putString, putVector + getters) that throw on underrun; shared by both sides | Done | `marshal.h`; `marshal_test` (11 cases); "why not raw pointers" in DESIGN "Wire format" |
| 3c | Client stubs: marshal, fresh `request_id`, block on future/condition variable, receiver thread routes RESPONSE vs PUSH | Done | `ChatClient`, `RpcClient::call` / `receiver_loop` |
| 3d | Server dispatch table `proc_id → handler`; unknown proc → ERROR | Done | `Dispatcher<Ctx>`; test returns `UNKNOWN_PROC` |
| 3e | Timeout (3 s), ≤3 retries, exponential backoff; dedup table keyed by (session, request_id), bounded, TTL → at-most-once; idempotency classification | Done | `RetryPolicy`, `DedupTable`; retry/dedup test + no-dedup control; DESIGN "RPC layer" table |
| 3f | Same RPC library over a Unix domain socket; local vs network latency | Done | `--unix PATH`; latency table §3 |
| 3g | *Bonus:* gRPC comparison | Not attempted (bonus) | Stretch work; scheduled only if on track at Day 14 (per pacing rules) |
| DD | Design document v1 → finalized at Checkpoint 1 (all 9 required sections) | Done | `docs/DESIGN.md` |

## 3. Test results

```
protocol_test          11 cases, 0 failed
marshal_test           11 cases, 0 failed
rpc_integration_test   13 cases, 0 failed
tests/run_demo.sh 4    DEMO PASSED: 4 bots, 2 groups, all broadcasts delivered, clean SIGINT shutdown
ASan + UBSan build     all 3 suites pass, no reports
TSan build             all 3 suites pass, 0 ThreadSanitizer warnings
```

**Retry + duplicate suppression (required Step 3 test).** The server's
fault-injection hook drops the first `SendMessage` reply *after* the handler
has run, which simulates a lost response.

| Scenario | Client retries | Handler executions | Messages in history | Outcome |
|---|---|---|---|---|
| Dedup **on** (our design) | 1 | **1** | **1** | Retry served from the dedup table, same `msg_id` returned (completed in ~370 ms with a 300 ms test timeout) |
| Dedup **off** (control) | 1 | 2 | **2** | Duplicate post: the at-least-once bug dedup prevents |

**Other end-to-end checks.**
- Broadcast fields: sender ID, timestamp and group ID are verified.
- History is capped at 50 and replays oldest→newest.
- Leave and disconnect send member-left pushes and fix member counts.
- Errors are checked for: `NOT_AUTHENTICATED`, `UNKNOWN_PROC`, `NOT_FOUND`, `NOT_MEMBER`, `ALREADY_EXISTS`, and `BAD_REQUEST` (garbage args).
- An HTTP request and a 2 GB `payload_len` sent to the port are both dropped, and the server keeps serving.
- A login sent 1 byte per `send()` is reassembled.
- An RPC with retries exhausted returns `TIMEOUT` with a bounded wait, and the connection stays usable.
- Stress: 20 clients × 25 messages = 500 posts and 9,500 pushes, all delivered in 0.13–0.17 s on 4 workers.

**RPC latency** (`ListGroups`, 5,000 calls after warm-up; single machine, Release build):

| Transport | p50 | p95 | p99 |
|---|---|---|---|
| TCP loopback | 65 µs | 89 µs | 115 µs |
| Unix domain socket | 69 µs | 97 µs | 118 µs |

*Interpretation:* on one machine the two transports are within noise of each
other. Our server-side path dominates the cost: the I/O thread hands each
frame to a worker, the worker wakes, and the client's receiver thread wakes
the caller. Loopback TCP already skips the NIC, so the extra TCP/IP stack work
is only a few µs. The real local-vs-network gap will show up in Week 3, when
we measure across two machines and over TLS. We will report both
configurations.

## 4. Wire capture

`docs/week1_rpc_capture.pcap` was recorded on loopback during the 4-bot demo.
It contains plaintext frames, which is the "before TLS" baseline for Step 4c.
Below is one `SendMessage` from that capture; TCP/IP headers are omitted and
our frame starts at `c4a7`:

```
c4a7 02 01 00000007 0005 0000 00000007 0000001e | 00000001 00000016 "back in os-class, bot1"
magic v2 REQ req_id=7 SendMsg flags seq=7 len=30 | group=1  textlen=22  text
```

`./build/frame_dump` prints the same field-by-field annotation for any frame.
With `tools/securechat.lua` loaded, Wireshark decodes each field and labels
packets, for example `[REQUEST SendMessage]`.

## 5. Design decisions made this week

1. **Thread model (b), poll + pool.** A connected chat client would pin a pool thread forever under the sample's design. DESIGN "How the server is put together" has the details.
2. **Lock order: session table → group table → group → leaf locks**, and no socket writes while holding a non-leaf lock. DESIGN "Concurrency and deadlock".
3. **A retry keeps its `request_id` but gets a new `seq_num`.** The server's dedup table can then match the retry, and the Step 4d anti-replay check (seq must strictly increase) will still accept it. We settled this now so Week 2 security doesn't break Week 1 retries.
4. **Dedup covers every procedure, not just non-idempotent ones.** It costs one map lookup and removes a class of bugs. The idempotency table is still in the design for the report question.
5. **In-progress state in the dedup table.** A retry that races the original execution is dropped rather than executed a second time.
6. **`AskBot` (proc 7) is already wired** through stubs, dispatch and dedup, and returns `NOT_IMPLEMENTED`. Steps 6–7 only replace the handler body.

## 6. Known limitations (scheduled fixes)

| Limitation | Why it is acceptable now | Fixed in |
|---|---|---|
| Login accepts any non-empty credential | No user DB yet; the wire format already carries the credential | Step 4a (Argon2id), Week 2 |
| Token returned but not yet checked per-RPC; session = TCP connection | Spec allows binding the session to the connection; dedup is scoped per connection | Step 4a/4c, Week 2 |
| No TLS / MAC; traffic is plaintext (see pcap) | Intentional baseline for the before/after capture | Step 4c/4d, Week 2 |
| Single FIFO task queue | Week 1 needs only a pool | Step 6, Week 2 |
| Concurrent requests from *one* client may complete out of order | Replies are matched by `request_id`; group order is fixed by `msg_id` assigned under the group lock | By design |
| Plain stderr logger | Call sites already go through `LOG_*` and `log::sanitize` | Step 5 log service, Week 2 |

## 7. Week 2 plan (Nov 23–29) — Checkpoint 2 gate

- **Student A:** TLS (OpenSSL, pinned self-signed cert), Argon2id auth + session tokens with expiry, ACL bitmask + `authorize()` in every handler, HMAC-SHA256 + seq replay protection, token-bucket rate limiting, privilege drop, `tests/attacker.cpp` (all 6 attacks with log evidence).
- **Student B:** LRU+TTL history cache with stats, log service as a separate unprivileged process over the Unix-socket RPC, persistence with restrictive permissions, Q0/Q1 scheduler (SJF + aging, bounded Q1 with `BUSY`), flood experiment, `@bot` in `--mock-llm` mode. GCP budget alert verification.

## 8. Repository contents

```
CMakeLists.txt  README.md  .gitignore
include/chat/  protocol.h marshal.h net.h rpc.h rpc_client.h rpc_server.h
               chat_client.h server.h thread_pool.h ring_buffer.h logger.h
src/           protocol.cpp net.cpp rpc_client.cpp rpc_server.cpp chat_client.cpp
               server.cpp server_main.cpp client_main.cpp echo_server.cpp
               frame_dump.cpp logger.cpp
tests/         test_util.h protocol_test.cpp marshal_test.cpp
               rpc_integration_test.cpp run_demo.sh
tools/         securechat.lua
docs/          DESIGN.md  WEEK1_PROGRESS_REPORT.md  week1_rpc_capture.pcap
```

## 9. Generative AI disclosure (§6)

We used Anthropic's Claude (Opus 5.5) this week. It generated the initial
implementation of the protocol, marshalling, RPC client/server, chat server
core, tests, demo script and Wireshark dissector, and drafted this report and
the design document from the assignment specification. The numbers in §3
come from building and running the suites (Release, ASan, TSan) and the demo
on Linux. We reviewed the code and re-ran `ctest` and `tests/run_demo.sh` on
our own machines before submitting. One bug was found and fixed during
testing: a teardown-order use-after-free in the stress test's push inboxes. Commits containing AI-generated code carry a `Co-Authored-By:` line.
