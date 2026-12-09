# SecureChat: Design

Khalil Manigaulte Jr. & Jaden Myers · v3.0 (final), Dec 9, 2026\
Repo: github.com/kdmjr0225123/securechat

SecureChat is a group chat server written in C++17. Clients talk to it over
our own binary RPC protocol inside TLS. This version covers everything built
through the final delivery: the transport, the RPC layer, the security layer,
caching, the separate log service, the two-level scheduler, and the assistant
with both a mock backend and a libcurl Vertex AI client. Measurements and test
results are in `docs/FINAL_REPORT.md`.

## How the server is put together

```
 chat_client (stubs + receiver thread)
      │  TLS 1.3, pinned cert; every frame HMAC-SHA256 + sequence number
      ▼
 ┌─────────────────────────────────── chat_server ───────────────────────────────────┐
 │  accept ─> TLS handshake threads (2, 5 s cap)                                     │
 │              │                                                                    │
 │              ▼                                                                    │
 │  I/O thread: poll() over all sockets; parse frames; in arrival order:             │
 │              verify MAC, then check seq (replay)                                  │
 │              │                                                                    │
 │              ▼                                                                    │
 │  Q0: 4 workers, shortest-job-first + aging + rate-limit penalty                   │
 │      token check ─> dedup table ─> handler (authorize()) ─> reply / pushes        │
 │              │ AskBot                                                             │
 │              ▼                                                                    │
 │  Q1: 2 workers, FCFS, max 32 (full ─> BUSY) ─> LlmBackend: mock | Vertex AI       │
 │                                                                                   │
 │  shared state (lock order): sessions ─> group table ─> one group ─> leaf locks    │
 │  caches: history LRU+TTL, bot answers LRU+TTL                                     │
 └──────────────┬────────────────────────────────────────────────────────────────────┘
                │ LogEvent RPCs over a Unix socket (same framing + RPC library)
                ▼
 log_service (separate process, own user): logs/ 0700, chat.log 0600, rotation
```

| Thread | How many | Job |
|---|---|---|
| I/O | 1 | accept; read; parse; MAC and sequence checks; hand frames to Q0 |
| Handshake | 2 | TLS handshakes, so a slow or silent client never stalls the I/O thread |
| Q0 worker | 4 | token check, dedup, run the RPC, send the reply and pushes |
| Q1 worker | 2 | bot answers and summaries (slow, LLM-bound) |
| Audit sender | 1 | ships queued log events to the log service; never blocks callers |
| Client receiver | 1 per client | verify each server frame, then route replies or pushes |

Two choices carry over from Week 1:

- **The I/O thread is the only reader.** Workers never read from sockets, so idle users cost nothing.
- **Connections are reference-counted.** Sockets close only when the last reference drops.

New this week:

- **Each connection wraps a `Transport`**, which is either plain or TLS.
- **Sockets are non-blocking after the handshake.** An OpenSSL connection can't be used by two threads at once, and we have one reader and many writers. So every `SSL_read`/`SSL_write` runs under a per-connection lock. A writer that would block releases the lock while it waits in `poll()`.
- **Accepted sockets set `TCP_NODELAY`.** Without it, a push queued behind an unacknowledged one waited about 40 ms for the peer's delayed ACK. The flood benchmark exposed this as a 43 ms p95 in the baseline. With the fix, p95 is 1.7 ms.

## Wire format

Every message is a 20-byte header plus a payload, plus a 32-byte MAC once a
session exists. All integers are big-endian and written field by field.

| Bytes | Field | Notes |
|---|---|---|
| 0–1 | magic | `C4 A7` |
| 2 | version | 2 |
| 3 | type | 1 request · 2 response · 3 push · 4 error |
| 4–7 | request id | chosen by the client; a retry reuses it |
| 8–9 | procedure | which RPC; pushes use 100+; log service uses 200+ |
| 10–11 | flags | bit 0 encrypted, bit 1 MAC present; other bits rejected |
| 12–15 | sequence | per connection and direction; strictly increasing |
| 16–19 | payload length | max 64 KB, checked before anything is allocated |
| 20… | payload | after login: 32-byte session token, then the arguments |
| +32 | MAC | HMAC-SHA256 over header + payload, under the session key |

Framing is unchanged from Week 1. Each connection buffers bytes until a whole
frame has arrived. A bad magic, version, type, flags or length closes the
connection after at most 20 bytes.

## RPC layer

| # | Call | Sends | Returns | Safe to repeat? | Permission needed |
|---|---|---|---|---|---|
| 1 | Login | username, password | token, user id, TTL | No | none |
| 2 | ListGroups | — | groups with member counts | Yes | session |
| 3 | CreateGroup | name | group id (caller becomes owner) | No | session |
| 4 | JoinGroup | group id | recent history | Yes | READ |
| 5 | SendMessage | group id, text | message id, timestamp | **No** | WRITE |
| 6 | LeaveGroup | group id | status | Effect yes, reply no | mediated, no bit needed |
| 7 | AskBot | group id, prompt | message id; answer arrives as a push | No | READ+WRITE; `/summarize`: READ |
| 8 | SetRole | group id, user, role | status | Yes | KICK; promoting needs ADMIN |

**Retries and duplicates are unchanged.**

- A call waits 3 s, then retries up to 3 times with backoff (100, 200, then 400 ms, plus jitter).
- A retry keeps its request id and gets a new sequence number.
- The server's duplicate table is keyed by (connection, request id). It holds 4,096 entries with a 60 s TTL and replays the saved reply instead of running the handler again.

That retry design was settled in Week 1 for exactly this week. The replay check rejects any sequence number that isn't higher than the last one, yet a legitimate retry still passes, because it carries a new number with the old id.

## Security

**TLS.** The server uses OpenSSL with a self-signed certificate.

- `scripts/gen_cert.sh` creates it with subject names for `localhost` and `127.0.0.1`.
- The client trusts only that one certificate (pinning): no system CAs, and verification is never turned off. It also checks that the certificate matches the host or IP it dialed.
- The demo negotiates TLS 1.3 with AES-256-GCM.
- In the Week 1 capture, the chat text is readable 40 times. In the Week 2 capture of the same demo, it appears 0 times.

**Accounts.** `users.db` stores `name:hash`, where each hash is Argon2id from libsodium's `crypto_pwhash_str` with a random salt. Salts mean two users with the same password get different hashes, so one precomputed table can't crack every account at once.

- The server refuses to start if the file is group- or world-writable.
- A verify costs about 50 ms at libsodium's interactive setting.
- An unknown username still pays for a dummy verify, so response time doesn't reveal which names exist.
- The wrong-password and unknown-user errors are identical.

**Sessions.** A successful login returns 32 random bytes from `randombytes_buf`, valid for 1 hour.

- Every later call carries the token. The server compares it in constant time (`sodium_memcmp`) and checks expiry before any handler runs.
- An expired session can log in again on the same connection.

**Integrity and replay.** Both sides derive a MAC key from the token with `crypto_kdf`. From then on, every frame in both directions is sealed with HMAC-SHA256 over the header and payload.

- The I/O thread checks the MAC first and the sequence number second. Checking the MAC first means a forged frame can't push the counter forward.
- These checks have to run on the I/O thread. Workers run requests in parallel, so a worker might see message 6 before message 5 and wrongly reject 5 as a replay.
- Three bad MACs on one connection close it.
- The client applies the same checks to everything the server sends.

**Permissions.** Each group maps user ids to roles, and each role is a bitmask:

| Role | Permissions |
|---|---|
| Owner | all (read, write, invite, kick, admin) |
| Moderator | everything but admin |
| Member | read + write |
| Muted | read |
| Banned | nothing |

- **One `authorize()` function checks every group operation.** It runs under the group's lock, so the check and the action can't race.
- **Roles belong to the user, not the connection,** so a ban survives reconnects and restarts.
- **Banning someone also removes them from the group immediately.**
- **The design is an access-control list attached to each group.** It is more flexible than Unix permission bits, which only distinguish owner, group and others. It isn't a capability system, because nothing the client holds grants rights.

**Rate limits.**

- **Messages and bot questions:** one token bucket per user (5 per second, bursts of 10). Going over returns `RATE_LIMITED` and demotes that user in the scheduler for 5 s.
- **Failed logins:** per IP address, a bucket of 10 refilling at 1 every 5 s. Per account, 5 straight failures lock it for 30 s, and during the lock even the right password is refused. Both checks run before the server spends CPU on Argon2id.

**Privileges and hardening.**

- If started as root, the server binds its port and reads its TLS key, then hands its data directory to the `--run-as` user and drops to it for good (`setgroups`, `setgid`, `setuid`, then verifying that `setuid(0)` now fails).
- The process `umask` is 077.
- The build uses `-fstack-protector-strong`, `_FORTIFY_SOURCE=2`, `-Wall -Wextra -Wpedantic` (zero warnings), and AddressSanitizer and ThreadSanitizer builds.

| What we protect | Attack | Defense | Evidence (attack lab) |
|---|---|---|---|
| Server memory | 4 GB length field | header check before allocating | dropped after 20 bytes; `malformed_frame TOO_LARGE` |
| Parser | garbage, truncated, bad version/type/flags, garbage args | strict parser, bounded decoder | 5/5 rejected, server alive; `malformed_frame BAD_*` |
| Message integrity | replaying a captured send | sequence check + HMAC | verbatim → `replay_rejected`; edited or other session → `mac_invalid`; 1 copy posted |
| Sessions | forged or expired token | constant-time compare, TTL | `token_invalid`, `session_expired` |
| Group privacy | banned user posting, rejoining, summarizing, self-promoting | `authorize()` everywhere | all FORBIDDEN; `acl_denied` |
| Accounts | password guessing | Argon2id, lockout, per-IP bucket | 5 failures → locked, right password refused; `login_lockout` |
| Availability | message flood | per-user bucket + scheduler demotion | 10 accepted, 30 limited; `rate_limited` |
| Confidentiality | sniffing, fake server | TLS 1.3 + pinned cert | plaintext refused; unpinned client refuses us |
| Logs | injected newlines, leaked secrets | sanitize twice; never log passwords or tokens | 0 passwords in logs; forged line test |

## Concurrency and deadlock

**Lock order:** users → groups → one group → leaf locks. The leaf locks are:

- a connection's session state, its write lock, and its TLS lock
- the duplicate table, both caches, the rate limiters and lockout table
- the audit queue, the scheduler, the user store, and the logger

**Rules:**

- Locks are only taken in that order.
- We never hold two group locks.
- We never take one leaf lock while holding another.
- We never write to a socket while holding a user, group-table or group lock.

Week 2 added several leaf locks. Two places needed care to keep the "never nest leaves" rule:

- `Connection::send` copies the session key under the state lock and releases it before taking the write lock.
- `authorize()` reads the requester's identity the same way.

**Why this can't deadlock.** A deadlock needs a cycle of threads, each waiting on a lock another one holds. Everyone acquires in the same order, so nobody ever waits on a lock earlier than one they hold, and no cycle can close. ThreadSanitizer, including its lock-order-inversion detector, reports nothing across all six suites.

**Join vs. disconnect race.** A client joining a group at the moment it disconnects was handled as in Week 1:

- Join records the group on the connection first, then checks under the group lock that the connection isn't closing.
- Disconnect marks the connection closing first, then removes it from every recorded group.

## Caching and storage

- **History:** a 50-message ring buffer per group, under the group's lock.
- **History cache:** an LRU+TTL cache of each group's serialized history: 64 groups, 30 s TTL.
  - Entries are `unique_ptr`s in a recency list, with a hash index, so every operation is O(1).
  - The cache is invalidated on every post, under the same group lock, so a join never sees stale history.
  - It tracks hits, misses, evictions, expirations and invalidations.
- **Bot answer cache:** same structure, 256 entries, 10 min TTL.
  - The key is a hash of the group, the scope, and the normalized prompt, so the same question asked twice is answered once.
  - A summary's key includes the latest message id, so new messages produce a new summary.
- **Persistence:** on shutdown the server writes groups, roles, history and user ids to `state.bin`. It writes a `0600` temp file, calls `fsync`, then `rename`s it over the old file, so a crash mid-save can't leave a half-written file. It reloads on start; bans survive restarts.

## Logging

- **The log service is its own process,** usually under its own user. The chat server can't open log files. It sends `LogEvent(time, user, ip, action, detail)` calls over a Unix socket, using the same framing, RPC library and duplicate table as chat.
- **Sending never blocks.** Events go through a bounded queue and a background sender. If the log service is down, events fall back to stderr and the sender reconnects every second.
- **Files:**
  - The service creates `logs/` as `0700` and `chat.log` as `0600`, appending with `write(2)`.
  - It rotates at a size limit, keeping N old files and deleting older ones; tested at 4 KB with 3 kept.
  - `LogRead` returns the last N lines.
- **`fsync` is a trade-off:**
  - Per event (`--fsync`), nothing is lost in a crash, but every event waits for the disk.
  - The default syncs on rotation and shutdown, so a power loss can lose the last few seconds of events, but logging never slows the server down.
- **Hygiene:**
  - Passwords and tokens are never passed to the logger.
  - User text has newlines and control characters replaced on both sides of the socket, so a username can't start a fake log line.

## Scheduling

```
 frame ─> Q0 (interactive), 4 threads ─────────────────────────────────────────────────────────
           shortest estimated job first (cost = running average of measured time per call type)
           anything waiting > 100 ms runs next (aging)
           users over their rate limit sort last for 5 s (penalty)
 AskBot ─> Q1 (LLM), 2 threads: first come first served, at most 32 waiting or running; full → BUSY
```

**Why shortest-first instead of round robin.** Chat requests are short and run to completion, so round robin's time slicing buys nothing. Shortest-first gives the lowest average wait. Login, at about 50 ms of Argon2id, is the one expensive call, and it naturally sorts behind cheap ones. Aging covers shortest-first's weakness, starvation. In a unit test, a long job under a sustained stream of shorter work:

- ran after 30 ms with aging (the threshold);
- waited 415 ms without it, until the stream stopped.

**Flood experiment** (`tests/sched_bench.cpp`). Eight chat clients send about 40 messages a second each, then 6 clients flood `@bot`. The mock answers in 200–400 ms.

| Scheduler | Chat p95 before flood | Chat p95 during flood | p99 during | BUSY replies |
|---|---|---|---|---|
| Separate queues (Q0 / Q1) | 1.7 ms | **0.74 ms** | 0.87 ms | 6,548 |
| One shared queue | 1.1 ms | **296 ms** | 332 ms | 0 |

With one queue, chat requests wait behind 300 ms bot calls. With separate queues, chat never notices, and the bounded Q1 pushes back with BUSY instead of growing without limit.

## AI assistant

- **What's built.**
  - `@bot` and `/summarize` are AskBot calls. The handler checks permissions, rate-limits, reserves a message id, and replies immediately. The answer comes later as a push.
  - Answers are posted to the group from user "bot" (id 0). A summary goes only to the person who asked.
  - A cache hit answers instantly.
  - Mock mode returns canned answers after a random delay, and all tests and benchmarks use it.
- **Safety that's already in place.**
  - The bot acts with the asker's permissions; summarizing needs READ.
  - Only that group's history is sent, newest first, capped at 4,000 characters.
  - Senders appear as pseudonyms ("User A", "User B"), never usernames, ids or IPs.
  - History goes inside a `<chat_history>` block labeled as data; literal
    `<chat_history>` tags inside messages are rewritten so they can't close the block.
  - Output is treated as untrusted: capped at 1,000 characters, control characters stripped.
  - If the backend fails, the bot says it's unavailable and chat continues.
- **Vertex AI client (`src/vertex.cpp`, `--llm vertex`).**
  - REST `generateContent` with libcurl + nlohmann/json; `systemInstruction` separate from the user part.
  - 5 s connect / 20 s total timeouts; retries only on 429, 5xx and transport errors
    (backoff 250 ms × 2^n, capped at 4 s, plus jitter, max 3 retries); no retry on other 4xx.
  - `TokenManager`: a refresher thread replaces the access token under a `shared_mutex`;
    a 401 forces a refresh. Credentials come from a VM service account, gcloud ADC, or `VERTEX_ACCESS_TOKEN`.
  - A global outbound token bucket (2/s, burst 5) keeps the whole server within quota.
  - Project, region and model come from flags or `VERTEX_*` variables, never code.
  - Cost controls: `maxOutputTokens` 512, the 4,000-character context budget, the answer cache, a bounded Q1,
    and a budget alert on the project.
  - Tested against a scripted HTTP server (`tests/vertex_test.cpp`), including prompt injection.

## Who's doing what

| Week | Khalil (network, RPC, security) | Jaden (server core, scheduling, storage, AI) |
|---|---|---|
| Nov 16–22 | protocol, framing, RPC, dedup, retry tests, capture | build, I/O thread + pool, groups, history, lock rule, shutdown, demo |
| Nov 23–29 | TLS, Argon2id auth, sessions, permissions, HMAC + replay check, rate limits, privilege drop, attack lab | LRU+TTL cache, log service, persistence, two-level scheduler, flood experiment, mock bot |
| Nov 30–Dec 9 | fault-injection harness (`bot_test`), sanitizer pass, benchmark suite (`perf_bench`), Vertex AI client and LLM security tests, final report | demo (Dec 1) |
