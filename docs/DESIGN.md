# Design Document — Secure Multi-Group Chat Server

**Version 1.1 — finalized at Checkpoint 1 (Nov 22, 2026)**\
Team: Khalil Manigaulte Jr. (Student A — network, RPC, security) · Jaden Myers (Student B — server core, scheduling, cache, logging, Vertex AI)

Sections 1–3 and 5 describe code that is built and tested. Sections 4 and 6–8
are the agreed plans for Weeks 2–3. We fixed them now so the interfaces do not
change later.

---

## 1. Architecture and thread model

```
                 ┌──────────────────────── chat_server process ─────────────────────────┐
 chat_client ──TCP──▶ ┌────────────┐  complete   ┌──────────────────────────┐            │
 (CLI + RPC   ◀──────│ I/O thread │──frames────▶│ task queue (FIFO, Wk1)   │            │
  stubs +     resp/  │  poll()    │             │ → Q0/Q1 scheduler (Wk2)  │            │
  receiver    push   │ accept,    │             └────────────┬─────────────┘            │
  thread)            │ recv,      │                          ▼                          │
                     │ FrameParser│               ┌──────────────────────┐              │
 local tools ─UDS───▶│ self-pipe  │               │ worker pool (N=4)    │              │
 (Step 3f)           └────────────┘               │ dedup → dispatch →   │              │
                          ▲ SIGINT                │ handler → send resp  │──push──▶ members
                          │ (self-pipe write)     └──────────┬───────────┘              │
                                                             ▼                          │
                        session table (L1) → group table (L2) → Group{shared_mutex,     │
                        members, RingBuffer<50>} (L3) → leaf locks (L4)                 │
                 └──────────────────────────────────────────────────────────────────────┘
   Week 2+: log service = separate unprivileged process over the same RPC lib (UDS)
   Week 3 : LLM worker pool (Q1, 2 threads) → Vertex AI over HTTPS (libcurl)
```

**Which thread owns what**

| Thread | Count | Owns / does | Never does |
|---|---|---|---|
| I/O thread | 1 | listen sockets, every `FrameParser`, the fd→Connection map; `poll()`, `accept()`, non-blocking `recv()`, enqueues complete frames | run handlers, block on one client |
| Worker | N (default 4) | runs one RPC: dedup check → handler → response; sends pushes | read from sockets |
| Client receiver | 1 per client | reads frames, routes RESPONSE/ERROR by `request_id` to the waiting stub, PUSH to callbacks | issue RPCs from inside a push callback |
| Main (server) | 1 | parses args, installs signal handlers, `wait()` | — |

**Why option (b).** The sample `handle_client` reads once and closes. A chat
client stays connected, so one-task-per-connection pins a pool thread per idle
user (option a needs one thread per connection). With one `poll()` thread,
idle connections cost nothing, and every unit of work is a short task. That
gives the Step 6 scheduler something real to schedule. `SO_SNDTIMEO = 5 s`
bounds how long a worker can block writing to a client that stopped reading.

**Connection lifetime.** `Connection` is held by `shared_ptr`; its destructor
closes the fd. The I/O thread calls `shutdown()` but not `close()` on
disconnect. A worker still holding the connection therefore can never write to
a recycled fd number.

**Signals.** `SIGINT`/`SIGTERM` → handler does an atomic store plus `write()` to
a self-pipe (async-signal-safe) → `poll()` wakes → I/O thread exits → pool
drains and joins → sockets shut down. `SIGPIPE` is ignored and every send uses
`MSG_NOSIGNAL`. `SIGALRM` timeouts are not needed: RPC timeouts use
`condition_variable::wait_for`.

## 2. Protocol header and framing

| off | size | field | notes |
|---|---|---|---|
| 0 | 2 | magic | `0xC4A7` |
| 2 | 1 | version | `2` |
| 3 | 1 | msg_type | REQUEST=1, RESPONSE=2, PUSH=3, ERROR=4 |
| 4 | 4 | request_id | client-chosen, matches reply to request; reused on retry |
| 8 | 2 | proc_id | RPC procedure (pushes: 100 NewMessage, 101 MemberEvent) |
| 10 | 2 | flags | bit0 encrypted, bit1 has-MAC; unknown bits rejected |
| 12 | 4 | seq_num | per-connection, per-direction counter; new value on every send, including retries |
| 16 | 4 | payload_len | ≤ `MAX_PAYLOAD` = 64 KB |
| 20 | n | payload | marshalled args/result |
| 20+n | 32 | mac | only if flags bit1 (Step 4d) |

- **Serialization:** field by field with `htons`/`htonl` + `memcpy` of single
  integers. A C struct is never written to the wire, because padding and
  endianness differ between machines.
- **Framing:** TCP is a byte stream. The server's `FrameParser` keeps a
  per-connection buffer, `feed()` appends whatever `recv()` returned, and
  `next()` returns one frame only when all `20 + n (+32)` bytes are there.
  One `recv()` can hold half a frame or several frames. The blocking client
  uses `recv_exact()`, which loops until exactly n bytes arrive or the peer
  closes.
- **Validate before allocating:** magic (checked after 2 bytes), version,
  type, flags and `payload_len > MAX_PAYLOAD` are all rejected from the
  header alone, before any body buffer is sized. A fatal parse result closes
  the connection.
- **Payload encoding (marshalling):** big-endian integers; strings and vectors
  carry a u32 length prefix. `Reader` throws on underrun, on a string over its
  per-field cap (names 32, text 4096), on a vector count over 10,000, and on
  trailing bytes. A handler that gets a malformed payload replies
  `ERROR BAD_REQUEST`.
- **ERROR payload:** `u16 code | string message`.

## 3. RPC interface, idempotency, retry and dedup

| proc_id | Name | Args | Result | Idempotent? | Safe under at-least-once? |
|---|---|---|---|---|---|
| 1 | Login | username, credential | token(32 B), user id | No — creates a session | No: retry → ALREADY_EXISTS |
| 2 | ListGroups | — | [(id, name, member_count)] | **Yes** (read-only) | **Yes** |
| 3 | CreateGroup | name | group id | No | No: retry → ALREADY_EXISTS, the caller never learns the id |
| 4 | JoinGroup | group id | recent history | Effectively yes (set insert; no 2nd join event) | **Yes** |
| 5 | SendMessage | group id, text | message id, timestamp | **No** | **No: retry = duplicate post** |
| 6 | LeaveGroup | group id | status | Effect yes, reply no | Mostly: retry → NOT_MEMBER error |
| 7 | AskBot | group id, prompt | message id (answer via PUSH) | No — costs API quota | No |

**Stubs.** `ChatClient::sendMessage(g, text)` marshals its args, then calls
`RpcClient::call()`. `call()` assigns a fresh `request_id`, registers a pending
entry, sends, and blocks on that entry's condition variable. The receiver
thread wakes it when the matching `request_id` arrives, or the timeout fires.

**Failure semantics.**
- Client: 3 s per-attempt timeout, up to 3 retries, backoff `100 ms · 2^k` +
  jitter. A retry **re-uses `request_id`**, so the server can recognize it,
  and **takes a new `seq_num`**, so the Step 4d anti-replay check still
  accepts it.
- Server: `DedupTable` keyed by `(session, request_id)`, bounded
  (4096 entries, FIFO eviction) with a TTL (60 s). States: `NEW` →
  `IN_PROGRESS` → `DONE(cached response)`. A retry that arrives while the
  original is still running is dropped, so the handler never runs twice. A
  retry after completion gets the cached reply, and the handler does not
  re-execute. Entries are erased on disconnect.
- Dedup applies to **every** procedure, so correctness never depends on each
  handler being idempotent. The table above records which procedures would
  also be safe without it.
- Scope: a session = one TCP connection in Week 1. Step 4a binds sessions to
  the login token, which lets dedup survive a reconnect.

**Local RPC (3f).** The same server also listens on a Unix domain socket
(`--unix PATH`, mode 0600) and runs the identical framing, dispatch and dedup
code. The Step 5 log service reuses this transport.

## 4. Threat model and ACL design (built in Week 2)

| Asset | Threat | Mitigation | Test (attack lab) |
|---|---|---|---|
| Server memory | Oversized `payload_len` | Header check before allocating (**done**) | `attacker.cpp` #1; already in `rpc_integration_test` |
| Parser | Truncated/malformed frames | Strict parser, `Reader` bounds (**done**) | #2; already in unit tests |
| Message integrity | Replay of a captured SendMessage | HMAC-SHA256 (`crypto_auth`) over header + payload; `seq_num` strictly increasing | #3 |
| Sessions | Expired / forged token | 32 B `randombytes_buf` token, 1 h expiry, `sodium_memcmp` | #4 |
| Group privacy | Posting to a group the user is banned from | `authorize(session, group, perm)` called by every handler | #5 |
| Accounts | Login brute force | Argon2id `crypto_pwhash_str`; per-IP token bucket + lockout | #6 |
| Confidentiality | Sniffing (see `week1_rpc_capture.pcap`: plaintext today) | OpenSSL TLS, self-signed cert pinned by the client | Wireshark before/after |
| Availability | Message flood | Token bucket per user, 5 msg/s, burst 10 | flood script |
| Logs | Log injection, secrets in logs | `log::sanitize()` (**done**); never log tokens or passwords | grep logs |
| Host | Server compromise | Drop privileges (`setgid`/`setuid`); log service runs as a separate user owning a `0700` directory | — |

**ACL:** per-group role → permission bitmask `READ=1, WRITE=2, INVITE=4,
KICK=8, ADMIN=16`. OWNER = 31, MODERATOR = 15, MEMBER = 3, MUTED = 1,
BANNED = 0. This is closest to a **capability-style ACL** attached to the
object (the group), unlike Unix rwx bits, which are fixed to three
owner/group/other classes. The report will develop this comparison.

## 5. Lock ordering rule and deadlock argument

```
L1 sessions_mu_   →   L2 groups_mu_   →   L3 Group::mu (one at a time; ascending id if two)
                                                   →   L4 leaf: Connection::state_mu,
                                                       Connection::write_mu, DedupTable,
                                                       logger, ThreadPool queue
```
1. A thread may acquire a lock only if every lock it already holds is
   **strictly earlier** in the order.
2. L4 locks are leaves: nothing is acquired while holding one.
3. **No socket I/O while holding L1–L3.** Handlers copy the recipient list
   under the group lock, release it, then send. Each send takes only that
   connection's `write_mu` (L4).

**Argument:** deadlock requires a cycle in the wait-for graph. Every
acquisition moves strictly forward in a total order, and a cycle would need
some thread to wait on an earlier lock while holding a later one, which rule 1
forbids. So no cycle can form (resource-ordering prevention: it breaks the
circular-wait Coffman condition). Rule 3 also keeps a slow client from
stalling other threads while a group lock is held. Rules 1–3 are checked by
code review against the `// L1`…`// L4` comments and by TSan runs: 0 data-race
reports in Week 1. TSan's lock-order-inversion detector also reported nothing.

**Membership race (join vs. disconnect)** is closed by ordering. Join records
the group in `Connection::joined` *before* inserting into `Group::members`,
then checks `closed` under the group lock. Cleanup sets `closed` *before* it
snapshots `joined`. Any join is therefore either seen by cleanup or refuses to
insert.

## 6. Cache design (Week 2, Step 5)

- **History:** per-group `RingBuffer<ChatMessage>` with capacity 50 (built),
  guarded by the group `shared_mutex`: readers = history fetch/list, writers =
  post/join/leave.
- **Hot-history cache:** LRU + TTL. Capacity 64 groups, TTL 30 s;
  `unordered_map<gid, list::iterator>` + `std::list` of
  `unique_ptr<Entry{gid, serialized history, expires}>`. Invalidated on post.
  Has its own mutex at L4 (it is a leaf). Stats: hits, misses, evictions.
- **LLM response cache (Week 3):** key = hash(normalized prompt + group
  scope), value = answer, LRU 256 entries, TTL 10 min. Same structure.

## 7. Scheduler design (Week 2, Step 6)

```
 I/O thread ──▶ classify(proc_id) ──┬──▶ Q0 (high): Login/List/Create/Join/Send/Leave ──▶ pool A (4 threads)
                                     │      policy: SJF on estimatedCost (EWMA per proc)
                                     │      aging: wait > 200 ms ⇒ boosted to front
                                     │      penalty: over-rate users demoted to tail
                                     └──▶ Q1 (low): AskBot, /summarize ──▶ pool B (2 threads)
                                            FCFS, bounded (32); full ⇒ ERROR BUSY
 Task{type, userId, enqueueTime, estimatedCost, fn}; per-task wait & service time recorded
```
We chose SJF over RR for Q0. Chat tasks are short and run to completion (no
preemption), so SJF minimizes mean wait. Aging covers SJF's starvation risk.
Key experiment: an AskBot flood with separate queues vs. one shared queue,
measuring chat p95 latency.

## 8. Vertex AI integration plan (Week 3, Step 7)

- **Auth:** `gcloud auth application-default login` locally (no key file).
  The service account has only `Vertex AI User`. A token manager refreshes the
  ~1 h access token under a `shared_mutex`.
- **Model/region:** read from config as the instructor specifies. Never hard-coded.
- **Rate limits:** a global token bucket on outbound calls; the per-user limit
  comes from Step 4e.
- **Failure handling:** `CURLOPT_CONNECTTIMEOUT` 5 s and `CURLOPT_TIMEOUT`
  20 s; retry 429/5xx with exponential backoff + jitter; no retry on 4xx auth
  errors. Fail closed for the bot ("unavailable") while chat continues.
- **Cost controls:** budget alert at a low threshold (Day 1). `maxOutputTokens`
  512. Response cache. A `--mock-llm` mode for all tests and benchmarks, with
  one small live run only.
- **Safety:** authorize READ before summarizing; send only one group's data;
  wrap history in delimiters as untrusted data; cap and strip the reply; send
  no usernames or IPs.

## 9. Task split and 3-week plan

| Week | Student A (KJ) | Student B (Jaden Myers) | Checkpoint |
|---|---|---|---|
| 1 (Nov 16–22) | Protocol v2, framing, marshalling, RPC client/server, dedup, retry tests, pcap | Repo/CMake, echo server, poll I/O thread, worker pool, groups/history, lock rule, SIGINT, demo script | **Nov 22: chat over RPC (met)** |
| 2 (Nov 23–29) | TLS, Argon2id auth, ACLs, HMAC + seq replay, rate limiting, privilege drop, `attacker.cpp` | LRU/TTL cache, log service process, persistence, Q0/Q1 scheduler, flood experiment, mock bot | Nov 29: attack lab passes, bot in mock mode |
| 3 (Nov 30–Dec 4) | Fault injection, TSan/ASan pass, benchmarks (TLS/MAC overhead, RPC latency) | Live Vertex AI, LLM cache, prompt-injection tests, benchmarks (scheduler, cache) | Dec 1 demo, Dec 4 report |

Both students: this document, benchmarks, demo rehearsal.
