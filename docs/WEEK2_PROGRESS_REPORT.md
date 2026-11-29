# Week 2 Progress Report: Security, Caching, Logging & Scheduling

**Project:** SecureChat, a secure multi-group chat server with RPC, scheduling, and an AI assistant\
**Period:** Week 2 (November 23 – November 29, 2026)\
**Team:** Khalil Manigaulte Jr. · Jaden Myers\
**Repository:** https://github.com/kdmjr0225123/securechat (will be made public at final submission, as instructed)\
**Checkpoint 2 status: MET.** The server runs over TLS and stops every attack in the attack lab, with log evidence for each one. Logging runs in a separate unprivileged process. Chat stays fast while the bot is flooded, and the bot answers in mock mode.

---

## 1. Summary

The server now covers everything Week 2 asked for:

- **Security:**
  - every connection is TLS 1.3, and the client pins our certificate;
  - logins are checked against Argon2id hashes;
  - sessions use 32-byte random tokens that expire;
  - each group has its own roles, and one function checks permission on every group operation;
  - every frame carries HMAC-SHA256, and sequence numbers are checked so replays are rejected;
  - messages and failed logins are rate-limited;
  - the server permanently drops root privileges after setup.
- **Caching and storage:** history is still a 50-message ring buffer per group, now backed by an LRU+TTL cache. A second cache stores bot answers. Groups, roles and history survive restarts.
- **Logging:** a separate `log_service` process owns the log files, and the chat server reaches it only over a Unix socket.
- **Scheduling:** a two-level scheduler. Chat requests go shortest-first, long-waiting tasks get boosted, and rate-limited users get demoted. Bot work has its own first-come-first-served queue with a cap, and a full queue replies BUSY.
- **Assistant:** `@bot` and `/summarize` work end to end in mock mode.

**Results:**

- **Tests:** 72 test cases across 6 suites, all passing, with zero reports under AddressSanitizer and ThreadSanitizer.
- **Attack lab:** all 8 attacks (the 6 required plus 2 extras) were stopped, and the log shows evidence for each.
- **Flood experiment:** while the bot was flooded, chat p95 latency stayed at **0.74 ms** with separate queues and rose to **296 ms** with one shared queue.

## 2. Objective checklist

| Area | What was required | Status | Where / evidence |
|---|---|---|---|
| Passwords | Argon2id hashing, never plaintext, salts | Done | `security.cpp` (`crypto_pwhash_str`), `users.db` = `name:$argon2id$…`, `chat_admin adduser`; ~50 ms per verify; `security_test` |
| Sessions | 32 random bytes, expiry, carried on every call, constant-time compare | Done | `randombytes_buf`, 1 h TTL, token prefixes every request, `sodium_memcmp`; attack 4 |
| Login protection | lockout / delay after repeated failures | Done | 5 failures → 30 s account lock + per-IP failure bucket, checked before Argon2id; attack 6 |
| Access control | role bitmask (READ 1, WRITE 2, INVITE 4, KICK 8, ADMIN 16), `authorize()` in every handler | Done | `rpc.h` roles, `Server::authorize`; new `SetRole` call; integration "ban" test hits every group call; attack 5 |
| TLS | OpenSSL, self-signed cert from `openssl req`, client verifies (never disabled) | Done | `transport.cpp`, `scripts/gen_cert.sh`; client pins the cert and checks host/IP; wrong cert rejected (test + attack 8) |
| TLS capture | before / after in Wireshark | Done | `docs/week1_rpc_capture.pcap` (chat text visible 40×) vs `docs/week2_tls_capture.pcap` (0×) |
| Integrity + replay | HMAC-SHA256 with a per-session key; seq must strictly increase | Done | key derived from token (`crypto_kdf`), `crypto_auth_hmacsha256` over header+payload, checked in arrival order on the I/O thread; attack 3 |
| Rate limiting | per-user token bucket (5/s, burst 10), per-IP for failed logins | Done | `rate_limit.h`; integration test + extra attack 7 |
| Privilege separation | drop root after binding; log service as a different user, log dir `0700` | Done | `server_main.cpp` (setgroups/setgid/setuid + check that `setuid(0)` now fails), `log_service --run-as`; dir `0700`, files `0600` verified |
| Hardening | `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra`, tests under ASan | Done | `CMakeLists.txt`; zero warnings; ASan + TSan runs in §3 |
| Attack lab | `tests/attacker.cpp`: oversized, malformed, replay, expired/forged token, banned posting, brute force | Done | 8/8 attacks stopped; `tests/run_attack_lab.sh` prints log evidence (§3.2) |
| Cache | circular buffer per group + LRU+TTL layer, `unique_ptr` entries, no leaks | Done | `cache.h`, history cache (64 groups, 30 s) + bot cache (256, 10 min); `cache_test`; ASan clean |
| Log service | separate process over Unix-socket RPC; create, read, rotate, delete old; `fsync` trade-off | Done | `src/log_service.cpp`; LogEvent / LogRead / LogRotate; rotation test (keep 3, oldest deleted) |
| Persistence | history to disk on shutdown, reload on start, restrictive permissions | Done | `state.bin` (`0600`, temp file + `fsync` + `rename`), `umask 077`; restart test (bans survive) |
| Log hygiene | never log passwords, tokens or keys; block log injection | Done | 0 passwords in attack-lab logs; newline-injection test |
| Scheduler | Q0 shortest-first (or round robin), Q1 first-come-first-served and bounded; aging; rate-limit demotion; BUSY; wait and service times | Done | `scheduler.cpp`; `scheduler_test` (8 cases incl. starvation with/without aging) |
| Flood experiment | bot flood with separate queues vs one shared queue | Done | `tests/sched_bench.cpp`, graph in §3.3 |
| Bot in mock mode | `@bot` / `/summarize`, async answer via push, response cache | Done | mock backend; permissions checked first; summary goes only to the asker; integration tests + demo |
| Optional | seccomp / chroot for the log process, virtual-memory simulation | Not attempted | Stretch goals; we chose to finish everything required first |

## 3. Results

### 3.1 Tests

```
protocol_test          11 cases   pass     (Release, ASan+UBSan, TSan)
marshal_test           11 cases   pass
security_test           9 cases   pass
cache_test              7 cases   pass
scheduler_test          8 cases   pass
rpc_integration_test   26 cases   pass     (all over TLS, with real logins)
-------------------------------------------------------------
72 cases · 0 failures · ASan/UBSan: 0 reports · TSan: 0 warnings
tests/run_demo.sh 4    DEMO PASSED: 4 bots over TLS, 2 groups, bot answer + private summary,
                       audit log, clean SIGINT shutdown
```

### 3.2 Attack lab

Output of `tests/run_attack_lab.sh`, which starts the log service, starts the server, runs `build/attacker`, and then reads the log file:

| # | Attack | Result | Log evidence (from `log_service`) |
|---|---|---|---|
| 1 | Header claims a 4 GB payload | Dropped after 20 bytes; nothing allocated | `malformed_frame detail=TOO_LARGE` |
| 2 | Garbage, bad version/type/flags, truncated frames, garbage arguments | 5/5 rejected; truncated frames cleaned up; server stays up | `malformed_frame detail=BAD_MAGIC` (×4) |
| 3 | Replay a captured SendMessage: verbatim, with seq edited, from another session | `REPLAY_REJECTED` / `INTEGRITY` / `INTEGRITY`; posted once | `replay_rejected … seq=4 <= last=4`, `mac_invalid` (×2) |
| 4 | Forged token, token without a session, token used after its 3 s expiry | All refused | `token_invalid` (×2), `session_expired` |
| 5 | Banned user posts, rejoins, asks the bot for a summary, promotes herself | All `FORBIDDEN` | `acl_denied … role=banned` (×4) |
| 6 | Password guessing (8 tries) | 5 refused, then locked; correct password also refused while locked | `login_failed` (×5), `login_lockout`, `login_locked` (×4) |
| 7 | *(extra)* Message flood | 10 accepted (burst), 30 `RATE_LIMITED`; user demoted in scheduler | `rate_limited` (×30) |
| 8 | *(extra)* Plaintext client; client without our pinned cert | No reply to plaintext; unpinned client refuses to connect | `tls_handshake_failed … wrong version number` |

The log contains 0 passwords. The log directory is mode `700` and the log file `600`. The full output is in `docs/attack_lab_output.txt`.

### 3.3 Flood experiment

Setup:

- 8 chat clients, each sending about 40 messages per second over TLS.
- After 3 s, 6 more clients start flooding `@bot`, each with a unique question so the cache never helps.
- The mock answers in 200–400 ms.
- The same load runs twice: once with our scheduler, once with a single shared queue on the same 6 threads and the same 32-task bot limit.

![Chat latency while the bot is flooded](bench/flood_latency.png)

| Scheduler | Chat p95 before flood | p50 during | **p95 during** | p99 during | Max during | BUSY replies |
|---|---|---|---|---|---|---|
| Separate queues (Q0 / Q1) | 1.71 ms | 0.48 ms | **0.74 ms** | 0.87 ms | 1.7 ms | 6,548 |
| One shared queue | 1.13 ms | 182 ms | **296 ms** | 332 ms | 346 ms | 0 |

**Why this happens.** With a single queue, every chat request waits behind bot tasks that each take hundreds of milliseconds. That's the classic short-jobs-stuck-behind-long-jobs problem (convoy effect). With separate queues, chat never touches the bot threads. The bot queue's cap turns overload into fast BUSY replies instead of an ever-growing backlog: chat's Q0 wait stayed at 0.10 ms p95. The baseline p95 for separate queues is slightly higher, but both are under 2 ms, which is within noise for a 3-second sample.

### 3.4 Other measurements

| What | Result |
|---|---|
| Argon2id login verify (interactive setting) | ~50 ms (why Login is the expensive task in Q0) |
| RPC round trip, TLS + HMAC, loopback | p50 71–85 µs, p99 132–166 µs (Week 1 plaintext p50: 65 µs) |
| Same over a Unix socket (HMAC, no TLS) | p50 64–71 µs |
| 20 TLS clients × 25 messages | 500 messages, 9,500 pushes delivered in 0.15–0.26 s |
| Aging, under sustained overload | long job runs after 30 ms with aging vs 415 ms without |
| Cache | history cache: repeated joins hit; posts invalidate (tested); bot cache: repeated question answered from cache |

## 4. Bugs we found this week

1. **Hidden 40 ms delay.** The flood benchmark's baseline showed a 43 ms p95 with both schedulers, so the scheduler wasn't the cause. Accepted sockets didn't set `TCP_NODELAY`, and a small push stuck behind an unacknowledged one waited for the peer's delayed ACK (Nagle). After the fix, baseline p95 is 1.7 ms.
2. **SIGPIPE through OpenSSL.** OpenSSL writes with plain `write(2)`, so the `MSG_NOSIGNAL` protection from Week 1 didn't cover TLS. Writing to a client that had just disconnected killed the test binary. All our binaries now ignore SIGPIPE.
3. **Privilege drop broke persistence.** Once the server stopped running as root, it couldn't write its own (root-owned) data directory. The directory is now handed to the unprivileged user before the drop.
4. **Permission check order.** The first attack-lab run reported attack 5 as failed. A banned user trying to promote herself got "can't change your own role" (`BAD_REQUEST`) instead of `FORBIDDEN`, so the attempt was refused but never logged as an access-control denial. `SetRole` now checks permission first, as every handler should.

## 5. Decisions made this week

- **Every call carries the token, *and* every frame is MAC'd with a key derived from that token.** Either alone has a gap: a bare token can be replayed if it ever leaks, and a MAC alone gives the server nothing to check for expiry. Together, a forged token fails the token check, and a stolen frame fails the MAC or sequence check.
- **MAC and sequence checks run on the I/O thread.** Workers run requests in parallel and would see sequence numbers out of order. The I/O thread sees them as they arrived. It checks the MAC *before* updating the sequence counter, so a forged frame can't push the counter forward and lock out the real client.
- **TLS handshakes run on two helper threads.** A client that connects and then stays silent can tie up a helper for at most 5 s, but never the I/O thread.
- **Shortest-first over round robin for chat.** Requests are short and non-preemptible, so shortest-first minimizes average wait. Login (Argon2id) sorts behind cheap calls on its own, and aging covers starvation.
- **The bot acts with the asker's permissions.** `/summarize` requires READ on that group and sends only that group's history. The summary goes to the asker alone, so a muted or banned user can't use the bot to read or post where they couldn't themselves.

## 6. Known limitations / Week 3 follow-ups

| Item | Note |
|---|---|
| Live Vertex AI | Week 3; plugs into the existing `LlmBackend` interface. Mock stays the default for tests and benchmarks |
| GCP project + budget alert | Must be confirmed set up before any live call |
| Bot queue tuning | With a cap of 32 and 2 threads, a full queue means about 5 s of waiting. We'll tune the cap against real API latency |
| Log socket permissions | Who may log is decided by the socket's group (`--socket-mode 0660`); the deployment steps are in the README, not automated |
| Sessions tied to one connection | Duplicate detection and sessions don't carry over a reconnect; the client simply logs in again |
| Optional hardening | seccomp/chroot for the log process not attempted |
| Single machine | All numbers are from one machine over loopback; Week 3 adds a two-machine run |

## 7. Week 3 plan (Nov 30 – Dec 4)

- **KJ:** fault injection (kill a client mid-message, dropped replies, injected bot timeouts), a 20–50 client random-traffic harness, TLS/MAC overhead and RPC latency benchmarks, final sanitizer pass.
- **Jaden:** live Vertex AI (auth, timeouts, retries, token refresh, outbound limiter), prompt-injection tests, cache hit-rate and scheduler benchmarks, live-mode cost check.
- **Both:** demo rehearsal for Dec 1, final report, make the repo public at submission.

## 8. Files added and changed

**Added (32):**

- Headers: `include/chat/{transport,security,scheduler,cache,rate_limit,audit,user_store,llm}.h`
- Sources: `src/{transport,security,scheduler,audit,user_store,llm,log_service,chat_admin}.cpp`
- Script: `scripts/gen_cert.sh`
- Tests: `tests/{attacker,security_test,cache_test,scheduler_test,sched_bench}.cpp`, `tests/{fixture,raw_conn}.h`, `tests/run_attack_lab.sh`
- Tools: `tools/plot_sched.py`
- Docs and data: `docs/WEEK2_PROGRESS_REPORT.md`, `docs/attack_lab_output.txt`, `docs/week2_tls_capture.pcap`, `docs/bench/{flood_latency.png, sched_multilevel.csv, sched_single.csv}`

**Changed (16):**

- Headers: `include/chat/{server,rpc,rpc_client,chat_client}.h`
- Sources: `src/{server,server_main,client_main,rpc_client,rpc_server,chat_client}.cpp`
- Tests: `tests/rpc_integration_test.cpp`, `tests/run_demo.sh`
- Project files: `CMakeLists.txt`, `README.md`, `.gitignore`, `docs/DESIGN.md`

About 5,800 lines added and 780 removed across 48 files.

## 9. Generative AI disclosure

We used Anthropic's Claude (Opus 5.5) this week, as in Week 1.

- **What it produced:** it generated most of the Week 2 implementation (TLS transport, security layer, scheduler, cache, log service, mock bot), the attack lab, the tests and benchmark, and drafts of this report and the design doc.
- **Where the numbers come from:** every result in §3 is from running the suites, the attack lab, the demo and the benchmark on Linux.
- **What we did ourselves:** we reviewed the code, and we re-run `ctest`, `tests/run_attack_lab.sh` and `tests/run_demo.sh` on our own machines before submitting. Each of us can explain the parts we own for the Dec 1 questions.
- **Bugs:** the four bugs in §4 were found during that testing and fixed.
- **Commits:** commits with AI-generated code carry a `Co-Authored-By:` line.
