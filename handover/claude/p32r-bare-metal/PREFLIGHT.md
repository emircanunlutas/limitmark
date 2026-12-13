# P3.2R generator preflight

Date: 2026-12-12. Agent: Claude. The candidate generator is a GCP e2-standard-4: 4 vCPUs = 2 physical cores, SMT siblings (0,2) and (1,3), Intel Xeon @ 2.20 GHz, Ubuntu 24.04.5, Node 22.23.3. It was qualified on loopback before any server rental. The harness is in [`preflight/`](preflight/). Raw window files (190 entries) stay in owner custody.

## Verdict

**O-2 as defined did not pass.** The definition was: zero scheduler drops, event-loop p99 under 25 ms and under 0.8 cores, fresh and reuse, at 50/150/260 requests/s.

- **Fresh connections:** the single-process generator drops schedule slots at 50 requests/s and above. The cause is V8 major-GC pauses of 20–31 ms about every 4.9 s.
- **Connection reuse:** 260 requests/s through the forward dropped 2 slots, and 150 requests/s dropped 2 in a 300 s window.

**The generator is suitable with conditions, for a bounded range.** Under a bounded schedule-loss rule (§5), one process through the restricted forward is generator-valid up to:

| Mode | Valid ceiling | Planned ceiling (METHOD's 1.3× rule) |
| --- | --- | --- |
| Fresh | 150 requests/s | ≈115 requests/s |
| Reuse | 400 requests/s | ≈300 requests/s |

Above those ceilings, measurements are **inconclusive (generator-limited)**.

**Latency through the restricted SSH forward is not a product latency.** sshd sends responses with Nagle's algorithm on. Responses larger than one SSH channel packet (32 KiB) wait for a delayed ACK, which adds up to ≈40 ms. The penalty depends on rate and response size.

## 1. Workload modes and what each costs the generator

Single process, 40,981 B responses, loopback reference on the other physical core. Each window is 30–45 s unless noted.

| Rate (req/s) | Fresh: gen CPU ms/req | Fresh: peak cores/s | Fresh: late skips (max lag) | Reuse: gen CPU ms/req | Reuse: peak cores/s | Reuse: late skips (max lag) |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | 7.05 | 0.10 | 0 | 3.87 | 0.06 | 0 |
| 50 | 4.9–5.0 | 0.31–0.34 | 0–1 (23 ms) | 1.74 | 0.15 | 0 |
| 100 | 4.5 | 0.55–0.58 | 5–6 (25 ms) | 1.60 | 0.23 | 0 |
| 150 | 4.0–4.1 | 0.68–0.70 | 15–21 (47 ms) | 1.36 | 0.36 | 3 (13 ms) |
| 200 | 3.8 | 0.90–0.91 | 42–48 (40 ms) | — | — | — |
| 260 | stopped: generator-headroom | 1.05 | — | 1.12 | 0.58 | 7 (16 ms) |
| 400 | — | — | — | 0.90 | 0.61–0.64 | 8–11 (26 ms) |
| 600 | — | — | — | 0.75 | 0.74 | 42 (46 ms) |
| 800 | — | — | — | 0.68–0.71 | 0.88–0.98 | 152–316, plus 56–61 in-flight-cap |
| ≥1000 | — | — | — | stopped: generator-headroom | 1.13 | — |

**Fresh** (`Connection: close`, a full TLS handshake per request, no resumption):
- It costs 3–5× the CPU of reuse.
- Its single-process CPU ceiling is between 150 and 200 requests/s.
- Each 45 s window churns thousands of TLS sockets. The generator's Mark-Compact pauses are 20–31 ms, about every 4.9 s.
- `--trace-gc` alignment places 24 of 26 traced skips on a GC pause (6/6, 5/5 and 13/15 in three windows).
- `--max-semi-space-size=64` changes neither the pauses nor the skips.

**Reuse** (keep-alive, `maxFreeSockets` 8, 99.8 % of requests reused):
- Only scavenges, all ≤ 2 ms.
- Its skips are of two other kinds:
  - the connection-establishment burst in the first 100 ms of a window;
  - rare stalls of about 10 ms, which are not GC.
- The CPU ceiling is between 600 and 800 requests/s. From 800 requests/s, tail latency fills the 64 in-flight slots.

**Latency floor on loopback:** fresh p50 ≈ 5 ms; reuse p50 0.7–1.7 ms, falling as the rate rises.

## 2. Transport: the restricted SSH forward

The forward policy is the campaign's own:
- `restrict,port-forwarding,permitopen`;
- `AllowTcpForwarding local`, `PermitTTY no`, `MaxSessions 0`;
- `ssh -N` with `LocalForward`.

Here ssh runs on the generator's core and sshd on the reference's core.

**Mechanism, confirmed by strace (`21-nodelay.sh`):**
- The client sets `TCP_NODELAY` on its transport socket (fd 3).
- sshd accepts the connection as fd 4 and never sets `TCP_NODELAY` on it. It sets it only on each channel's target socket.
- Under `restrict` with `-N` there is no session and no pty, so sshd never switches the connection to interactive mode.
- Responses therefore leave sshd under Nagle's algorithm. A response written as two SSH channel packets (more than 32 KiB of payload) sends its second packet only after the client's delayed ACK.
- The behaviour is built into OpenSSH. Neither config file has a setting that removes it.

| Measurement (p50 full response) | 40,981 B | 12,465 B |
| --- | --- | --- |
| Forward, reuse, 25 req/s | 42.2 ms | 3.9 ms |
| Direct, reuse, 25 req/s | 1.5 ms | 1.4 ms |
| Forward, reuse, 150 req/s | 7.46 ms | 1.61 ms |
| Forward, fresh, 50 req/s | 25.4 ms | 6.1 ms |

**Forwarded 40,981 B latency falls as the rate rises.** The reuse p50 is:

| Rate (req/s) | 25 | 50 | 100 | 150 | 260 | 400 |
| --- | --- | --- | --- | --- | --- | --- |
| p50 | 41 ms | 21 ms | 10.9 ms | 7.4 ms | 4.5 ms | 3.0 ms |

Direct, the same series stays at 0.8–1.5 ms.

Fresh connections add a channel open and close per request. Fresh p50 is:

| Rate (req/s) | 10 | 25 | 50 | 100 |
| --- | --- | --- | --- | --- |
| Forward | 47 ms | 45 ms | 25 ms | 15.6 ms |
| Direct | ≈5 ms | not measured | ≈5 ms | ≈5 ms |

At 25 requests/s even the fresh TTFB is 44 ms.

**SSH CPU, ssh + sshd together:**
- 1.8–2.0 ms per fresh request;
- 0.66–0.84 ms per reuse request, or 0.60 ms at 12,465 B.
- At most 0.31 cores per process at 1,000 requests/s, so SSH CPU never limited a valid window.
- In the campaign sshd runs on the host under test, so keep it off the application cpuset (M1).

**Not testable on loopback:**
- WAN RTT and loss;
- head-of-line blocking on the single TCP stream;
- NAT behaviour;
- how delayed-ACK interacts with a real RTT.

METHOD's same-host vs external reference curves measure these at commissioning.

## 3. Reference and harness limits

- **Reference:**
  - CPU stayed at or under 0.72 cores in every window, so it never limited a valid window.
  - At 800 requests/s through the forward, socket churn (468 sockets) produced 3 `ECONNRESET`s against its `maxConnections` 80.
  - That happened only after the generator was already saturated, so it is excluded from the ceilings.
- **Harness:**
  - `reads.mjs` caps one process at 300 requests/s and 64 in flight.
  - In reuse, that cap sits at the generator's own planned ceiling. Above it, only several processes help, and `reconcile.py` already accepts several client files.
  - Two processes on SMT siblings of one core did worse than one: at 150 requests/s fresh, 27 skips and event-loop p99 30.6 ms.
  - Two processes on separate physical cores could not be tested here, because the reference occupies the second core.

## 4. Measurement reliability

**Repeatability, three 45 s repeats through the forward:**

| Case | p50 | p99 | Generator CPU |
| --- | --- | --- | --- |
| Fresh 50 | 25.11 / 25.44 / 25.58 ms | 45.28 / 45.41 / 45.46 ms | 5.11 / 5.06 / 5.10 ms/req |
| Reuse 150 | 7.46 / 7.45 / 7.38 ms | 9.80 / 10.32 / 9.75 ms | 1.33 / 1.34 / 1.30 ms/req |

**Sustained 300 s windows:**
- Fresh 50: 12 skips in 15,000 slots (0.08 %).
- Reuse 150: 2 in 45,000.
- Neither showed latency drift.

**Host conditions:**
- Steal 0.04–0.18 %.
- Background 0.12–0.26 cores of 4. It came from an earlier co-tenant deployment and two SSH tunnels stuck in restart loops.
- Skips coincide with GC pauses, not with the co-tenant's periodic jobs, which run at 5 s and 49 s intervals.
- Clock synchronized; offset 4 µs, RMS 1.3 ms.

**Platform:** e2 machines can land on a different CPU platform after a stop/start. Repeat a two-minute check at campaign start.

## 5. Proposed generator-validity rule (owner decision)

METHOD requires zero scheduler drops. A GC-bound open-loop Node client cannot meet that in fresh mode at ≥ 50 requests/s, and not in 300 s reuse windows at 150 requests/s.

Proposed window rule, each condition recorded per window:
- scheduler-late skips ≤ 1 % of planned slots;
- every skip lag ≤ 50 ms;
- zero in-flight-cap skips;
- peak per-second generator CPU < 0.8 cores;
- event-loop p99 < 25 ms;
- no generator-headroom stop.

Lag-corrected latency (lag + full) is reported alongside.

| Through the forward | Strict METHOD rule | Proposed rule |
| --- | --- | --- |
| Fresh, highest valid | 25 req/s (at 50, 4 of 7 windows passed) | 150 req/s (0.58 %, lag ≤ 33 ms) |
| Reuse, highest valid | 100 req/s (at 150, 4 of 6 passed) | 400 req/s (0.13 %, lag ≤ 25 ms) |
| Planned ceiling (÷1.3) | fresh ≈ 19, reuse ≈ 77 | fresh ≈ 115, reuse ≈ 300 |

Under the strict rule most of METHOD's sweep (5–100 requests/s, with 150/200 conditional) would be generator-inconclusive in fresh mode.

## 6. Can the methodology establish a product capacity boundary?

**Only inside the generator- and transport-valid range, and only from server-side evidence.**

**Product mechanisms expected from code and PR100** (to be measured on the hardware):
- The gateway is one event loop. Each request makes at least three synchronous `fsync` calls and uses about 2.3–2.6 ms of main-thread CPU in the reuse window (PR100 probe).
- Its serial ceiling is about 1000 / (c + 3f) requests/s, with c = CPU ms per request and f = fsync ms. On the rented EPYC, a faster core and enterprise NVMe could put that ceiling above 300 requests/s in reuse.
- Fresh mode adds server-side TLS handshakes.
- If the knee lies above the planned ceilings in §5, the campaign shows only "capacity ≥ the highest valid rate" for that mode. That is a lower bound, not a boundary. The earlier 150–300 requests/s figures have the same status.

**Latency:**
- Forwarded client latency is confounded by the transport's Nagle/delayed-ACK stall, which varies with rate and size.
- Locate the knee with server-side evidence:
  - throughput and refusal reasons;
  - gateway main-thread CPU and runnable wait;
  - serial `fsync` time;
  - receipts.
- Report latency for thresholds and comparisons from the gateway's own timings.
- Report forwarded latency only next to the reference arm at the same rate and response size.
- Matched AB/BA pairs at one rate and size cancel the transport artifact to first order, so within-pair medians remain usable.

**To make a boundary reachable above these ceilings, the owner can choose one or more of:**
1. Two generator processes, one per physical core, validated at commissioning against the server-side reference.
2. A larger dedicated generator. This needs owner approval and quota.
3. A second same-site host.

Otherwise, label those points generator-limited.
