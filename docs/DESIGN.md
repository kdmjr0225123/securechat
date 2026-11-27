# SecureChat — Design

Khalil Manigaulte Jr. & Jaden Myers · v1.1, Nov 22, 2026\
Repo: github.com/kdmjr0225123/securechat

SecureChat is a group chat server written in C++17. Clients talk to it over
our own binary RPC protocol. This document covers what is running today: the
transport, the RPC layer and the server core. It also covers the decisions we
have already made for security, caching, scheduling and the AI assistant, so
the interfaces stay stable while we build those parts.

## How the server is put together

```
                ┌──────────────────── chat_server ─────────────────────┐
 chat_client ─TCP─▶ I/O thread ──▶ work queue ──▶ worker pool (4)      │
 (stubs +   ◀──────  poll() on       complete      dedup → handler     │──▶ pushes to
  receiver)     │    all sockets,    frames        → reply             │    members
 local tools ─UDS─▶  parses frames,  (FIFO now,                        │
                │    self-pipe       two-level later)                  │
                │ shared state: users → groups → one group             │
                │               (members, last 50 messages)            │
                └──────────────────────────────────────────────────────┘
 later: separate log process over the same RPC (Unix socket);
        Vertex AI calls on their own small thread pool
```

The sample code from class gave each connection one pool task that read once
and closed. That doesn't work for chat, because clients stay connected and an
idle reader would hold a pool thread forever. So one thread owns all the
sockets: it calls `poll()`, reads whatever bytes are ready, and only hands a
frame to the pool once the whole frame has arrived. Workers never read from
sockets. They run one request, write the reply, and move on. With this split,
idle users cost nothing, and every unit of work is short enough to schedule
properly later.

| Thread | How many | Job |
|---|---|---|
| I/O | 1 | accept, read, frame parsing, enqueue; owns the connection map |
| Worker | 4 (configurable) | run one RPC, update shared state, send reply and pushes |
| Client receiver | 1 per client | match replies to waiting calls by request id; hand pushes to the UI |

A few smaller choices:

- Connections are reference-counted. The fd is closed only when the last
  reference drops, so a worker can never write into a recycled fd number.
- Ctrl-C writes one byte to a pipe that `poll()` is watching. The I/O loop
  exits, the pool drains, and sockets close.
- `SIGPIPE` is ignored, and every send uses `MSG_NOSIGNAL`, so a client that
  disappears can't kill the server.
- Workers get a 5 s send timeout, so a client that stops reading only stalls
  its own reply.

## Wire format

Every message is a 20-byte header plus a payload, plus a 32-byte MAC once
integrity checking is on. All integers are big-endian, and each field is
written individually. We never copy a struct onto the wire, because padding
and byte order aren't portable.

| Bytes | Field | Notes |
|---|---|---|
| 0–1 | magic | `C4 A7` |
| 2 | version | 2 |
| 3 | type | 1 request · 2 response · 3 push · 4 error |
| 4–7 | request id | chosen by the client; a retry reuses it |
| 8–9 | procedure | which RPC; pushes use 100+ |
| 10–11 | flags | bit 0 encrypted, bit 1 MAC present; other bits rejected |
| 12–15 | sequence | per connection, goes up on every send (retries included) |
| 16–19 | payload length | max 64 KB |

TCP doesn't preserve message boundaries. Each connection therefore keeps a
small buffer. Bytes are appended as they arrive, and a frame comes out only
once all of it is present. A single read can produce half a frame or three of
them.

The header is checked field by field as it arrives: magic, version, type,
flags, and then length. Anything wrong closes the connection before we
allocate space for a body. Someone who sends "payload is 4 GB" gets
disconnected after 20 bytes.

Payloads use length-prefixed strings and lists. The decoder enforces a cap on
every field and rejects trailing bytes. A truncated payload throws, and the
client gets a `BAD_REQUEST` error back, rather than the server reading past
the buffer.

## RPC layer

| # | Call | Sends | Returns | Safe to repeat? |
|---|---|---|---|---|
| 1 | Login | username, credential | session token, user id | No |
| 2 | ListGroups | — | id, name, member count per group | Yes |
| 3 | CreateGroup | name | group id | No (second try fails, id is lost) |
| 4 | JoinGroup | group id | recent history | Yes |
| 5 | SendMessage | group id, text | message id, timestamp | **No (posts twice)** |
| 6 | LeaveGroup | group id | status | Effect yes, reply no |
| 7 | AskBot | group id, prompt | message id (answer arrives as a push) | No (costs API quota) |

On the client, each call is an ordinary C++ function, for example
`client.sendMessage(g, "hi")`. Underneath, it encodes the arguments, assigns a
request id, sends, and waits on a condition variable. A background receiver
thread wakes it when the matching reply arrives. Pushes (other people's
messages, joins and leaves) go to callbacks instead.

**Retries.** Each attempt waits 3 s. After a timeout we back off 100, 200 and
then 400 ms (plus random jitter) and resend, up to 3 times.

**Lost replies.** If the server ran `SendMessage` but the reply never arrived,
a plain retry posts the message twice. To prevent that, the server remembers
recent results, keyed by connection and request id. A repeat of a finished
request gets the saved reply, and the handler doesn't run again. A repeat
that arrives while the original is still running is ignored. The table holds
4,096 entries, expires them after 60 s, and is cleared when the connection
closes. We apply it to every call, not just the unsafe ones. It costs one
lookup, and nobody has to remember to opt in.

A retry keeps its request id but takes a new sequence number. The server
needs the same id to spot the duplicate. The replay check we add next week
rejects any sequence number that isn't higher than the last one, so a resend
with the old number would be refused.

We tested this by making the server drop the first `SendMessage` reply. With
dedup on, the client retried once, the handler ran once, and history had one
message. With dedup off, the handler ran twice and history had two.

The server also listens on a Unix domain socket, using the same code. The log
service will use it, and it gave us the local vs. network latency numbers in
the progress report.

## Concurrency and deadlock

Shared state has three levels: the user table, the group table, and each
group (its member list and a 50-message circular history). Each level has its
own `shared_mutex`, so readers like ListGroups and history fetches don't block
each other.

**Locking rule:** users → groups → one group → small leaf locks (a
connection's write lock, the dedup table, the logger).

- Locks are only taken in that order.
- We never hold two group locks. If that's ever needed, lower id first.
- Nothing is acquired while holding a leaf lock.
- We never write to a socket while holding a user, group-table or group lock.
  Handlers copy the recipient list, unlock, then send.

Why this can't deadlock: a deadlock needs a cycle of threads, each waiting on
a lock another one holds. Since everyone acquires in the same order, nobody
ever waits on a lock that comes earlier than one they hold, so a cycle can't
close. Keeping network writes outside the locks also means one slow client
can't freeze a whole group. ThreadSanitizer, which also flags lock-order
inversions, reports nothing on our test suite.

One race needed care: a client joining a group at the same moment it
disconnects. Join records the group on the connection first, then adds the
member, after checking under the group lock that the connection isn't
closing. Disconnect marks the connection closing first, then removes it from
every recorded group. Either cleanup sees the join, or the join backs out.

## Security plan

Today's traffic is plaintext. Our packet capture shows chat text in the
clear, and that capture is our before picture.

| What we protect | Attack | Defense | How we'll show it |
|---|---|---|---|
| Server memory | huge length field | header check before allocating (**done**) | attacker script + existing test |
| Parser | truncated / garbage frames | strict parser and decoder (**done**) | attacker script + unit tests |
| Passwords | stolen user file, guessing | Argon2id hashes (libsodium); lockout + per-IP limit | brute-force run in attack script |
| Sessions | forged or expired token | 32 random bytes, 1 h expiry, constant-time compare | replay old token |
| Message integrity | replaying a captured send | HMAC-SHA256 per session + increasing sequence | resend recorded packet |
| Group privacy | banned user posting | role bitmask checked in every handler | post as banned user |
| Confidentiality | sniffing | TLS (OpenSSL), client pins our cert | capture before/after |
| Availability | flooding | token bucket, 5 msg/s per user, burst 10 | flood script |
| Logs | injected newlines, leaked secrets | sanitize user text (**done**); never log tokens | grep the logs |

**Permissions:** each group maps users to a role. Each role is a bitmask over
read, write, invite, kick and admin:

| Role | Permissions |
|---|---|
| Owner | all |
| Moderator | everything but admin |
| Member | read + write |
| Muted | read |
| Banned | nothing |

**Privileges:** the server drops root right after binding if it ever starts as
root. Logs go to a separate process running as another user, which owns a
`0700` log directory.

## Caching and storage plan

- **Group history:** already in place as a 50-message ring buffer per group,
  under the group's lock.
- **Hot-group cache:** LRU with a 30 s TTL, sized for 64 groups, invalidated
  when someone posts. It gets its own lock, treated as a leaf, and tracks
  hits, misses and evictions.
- **Bot answer cache:** same structure, keyed by a hash of the prompt plus the
  group, 256 entries, 10 min TTL.
- **Persistence:** on shutdown, history is written to disk with owner-only
  permissions and reloaded on start.

## Scheduling plan

```
 incoming request ──┬──▶ fast queue: login, list, join, send, leave ──▶ 4 threads
                    │      shortest-estimated-first; anything waiting > 200 ms jumps ahead;
                    │      users over their rate limit go to the back
                    └──▶ slow queue: bot questions, summaries ──▶ 2 threads
                           first-come first-served, max 32; full → "busy" error
```

Chat requests are short and run to completion. Shortest-first therefore gives
the lowest average wait, and the 200 ms boost covers its starvation problem.
Bot calls take seconds, so they get their own threads and can never hold up
chat. We'll check this by flooding the bot and measuring chat latency against
a single shared queue.

## AI assistant plan

- **Auth:** `gcloud` application-default credentials, so no key file sits on
  disk. The service account only has the Vertex AI User role. Model and
  region come from config.
- **Timeouts:** 5 s to connect, 20 s total.
- **Retries:** on 429 and 5xx only, with backoff and jitter. Never on auth
  errors.
- **Rate limit:** a global limiter on outbound calls keeps us inside quota.
- **Cost:** a budget alert set from day one, 512-token answers, and the answer
  cache. A `--mock-llm` mode backs all tests and benchmarks, plus one small
  live run.
- **Safety:** only summarize groups the requester can read, and send one
  group's messages at a time. Chat text goes in a clearly marked block as
  data, not instructions. Replies are length-capped and stripped of control
  characters. No usernames or IPs leave the server. If the API is down, the
  bot says so and chat keeps working.

## Who's doing what

| Week | KJ (network, RPC, security) | Jaden (server core, scheduling, storage, AI) |
|---|---|---|
| Nov 16–22 | protocol, framing, RPC client/server, dedup, retry tests, capture | build setup, I/O thread + pool, groups and history, locking rule, shutdown, demo script |
| Nov 23–29 | TLS, password auth, permissions, HMAC + replay check, rate limits, attack script | caches, log process, persistence, two-queue scheduler, flood test, mock bot |
| Nov 30–Dec 4 | fault injection, sanitizer pass, TLS/RPC benchmarks | live Vertex AI, prompt-injection tests, scheduler/cache benchmarks |

Both of us: this document, benchmarks, demo rehearsal.
