# Post-mortem — 2026-12-04: the chain that was two nodes, and the split that would not close

**Chain** `b10coin-simnet-3` · **Release** 0.1.11 (`f38cf9f`) · **Duration** 2026-12-01 20:52 → 2026-12-04 22:12 (≈73 h)
**Author** Hermes (session with the operator) · **Status** resolved; every code action item deployed and verified, `pmset` declined by the operator (§8.1), closing state in §10

---

## 1. Summary

For most of three days the live chain ran at roughly **0.6 % of its capacity** (5.4 blocks/min against ~960), and every diagnostic on the operator's Mac said the *network* was at fault. It was not. Two independent faults were stacked:

1. **A duplicate seat.** Two Macs were running validator seat 2 at the same time. The relay showed `conns=4` on a 3-seat network, and the public snapshot (pushed by the other Mac) was 1.1 M blocks ahead of the node on this one. Under a 3-of-3 quorum the local node could never commit, so it sat in ever-higher rounds while its peers appeared to run away from it. Every measurement taken on this Mac — height, round, "peers ahead" — described a machine that was not part of the committee in any meaningful sense.

2. **macOS DarkWake.** The Mac slept or entered DarkWake **426 times in two days**. Each transition froze the node mid-sync; it resumed, caught up a burst of ~5,000 blocks in an hour, and slept again. `caffeinate -s` was running and its `PreventSystemSleep` assertion was held the whole time — it was simply not the assertion macOS honours for idle sleep.

Once the duplicate was stopped and the node restarted under `caffeinate -dims`, it synced **1,099,339 blocks in 3 h 10 m at ~101 blocks/s** with **zero** sleep events and **zero** watchdog restarts — the first clean run this machine had produced. At the tip, a third, older fault appeared: the committee stood at one height with all three seats reachable and **nothing committing**, because their round ladders had diverged. A `rounds.log` reset closed it in seconds.

A fourth finding is a defect *we introduced*: adding per-peer heights to `/status` broke the stall watchdog's height parser, which had been written when there was one height in that JSON. It did not cause the outage, but it made the watchdog's answers wrong for the hours it was live, and only the test written alongside the fix caught it.

---

## 2. Impact

| | |
|---|---|
| Chain throughput, 12/01 16:00 → 20:56 | **1,606 blocks in 5 h** (5.4/min; expected ~960/min) |
| Chain throughput, 12/02 (healthy) | ~720,000 blocks in 13.5 h (~14.8 blocks/s) |
| Public page | stale for up to 56 min at a time; pushed a height 1.1 M behind the real chain while the duplicate was live |
| Watchdog restarts (all time) | 67; last before this incident: 12/01 15:34 |
| Node restarts (log lifetime) | 74 |
| Data loss | none — `locks.log` was never written by these procedures |
| Unsafe events | none observed; a duplicate seat is a *safety* smell rather than a proven double-sign, and every vote this node cast was its own |

---

## 3. Timeline

| time (EET) | event |
|---|---|
| 12/01 20:52 | both Pis drop from the relay during their 0.1.11 upgrade; chain pauses ~7 min, resumes at 20:56 (`conns=3`) |
| 12/01 23:09 | last deep sleep of the night; chain runs at full rate overnight |
| 12/02 10:30 | operator asks for a status sweep: **0 stalls that day**, ~16 blocks/s, all seats at round 0 |
| 12/02 (later) | this Mac's node begins to fall behind; `pmset` still reports `sleep 1`, `powernap 1` |
| 12/04 13:02 | status check: this seat at **18,085,874**, peers at **19,195,032** (gap 1.10 M); rounds 49–61 climbing, `lock` empty; relay `conns=4`; site snapshot fresh at **19,196,429** |
| 12/04 ~13:10 | evidence assembled: 426 sleep/DarkWake events since 12/03; `caffeinate` asserting for 25 h; 1,606 blocks in 5 h the previous evening; 74 node starts |
| 12/04 18:4x | operator: *"stop the seat on this mac — there is another mac that's running"* → node, watchdog and pusher `bootout` + `disable`; RPC down; caffeinate released |
| 12/04 18:47 | duplicate confirmed: site `chain.json` fresh at **19,196,429** while this node was stopped → another host was serving the page |
| 12/04 18:49 | operator: *"start the node … and sync"* → plist changed `caffeinate -s` → **`-dims`**; node started at **18,104,178** |
| 12/04 18:50–21:59 | sync at a steady **101 blocks/s**, 1.099 M blocks, **0 sleeps, 0 restarts** |
| 12/04 21:59:18 | tip reached; stall line: `no block for 97 rounds at height 19203517 (round 97, step propose, proposer=2, lock=none): quorum reachable with 3 of 3 power (quorum 3)` |
| 12/04 21:59–22:10 | rounds climb 97 → 177 with the height frozen; all three seats level at 19,203,517 |
| 12/04 22:10 | operator: *"restart this seat"* → `rounds.log` (43 B) moved to `rounds.log.stall-1796415097`, `locks.log` untouched (1,875 B) |
| 12/04 22:12:07 | **converged**: height 19,206,573, round **0**, all three seats level |
| 12/04 22:12+ | commits resume; site snapshot 5 s old at 19,206,868 |

---

## 4. Evidence

**The duplicate, as numbers.** A 3-of-3 committee cannot advance without every seat, yet this node's peers kept moving while it could not commit — and the file served to the public was fresher and higher than this node's own state:

```
this Mac (13:02)   18,085,874   round 61   peers 19,195,763 / 19,195,813
site chain.json    19,196,429   updated 20 s ago      ← pushed by another host
relay conns=4       for a network with three seats
```

`conns=4` was the tell. One seat index was being served by two processes on two machines.

**The sync that never completed.** The node's height moved in bursts of ~5,000 blocks every 1–2.5 hours — exactly the interval between DarkWake transitions:

```
00:40  height moved 18,025,074 -> 18,030,404 after 4582s
03:05  height moved 18,030,404 -> 18,035,293 after 8742s
05:19  height moved 18,035,293 -> 18,040,205 after 8009s
07:04  height moved 18,040,205 -> 18,045,018 after 6279s
09:36  height moved 18,045,018 -> 18,050,187 after 9129s
```

**The power management, as numbers.**

```
pmset -g custom (AC)      sleep 1   powernap 1   disksleep 10
pmset -g log              426 Sleep/DarkWake events since 2026-12-03
pmset -g assertions       pid 1029(caffeinate) 25:09:27 PreventSystemSleep  ← held, and not enough
12/01 18:53:34  Sleep  Entering DarkWake state due to 'Idle Sleep'  Using AC
```

`caffeinate -s` asserts *PreventSystemSleep*; macOS still enters DarkWake on idle. `-dims` asserts display, idle, disk **and** system sleep, and held for the entire 3-hour sync (0 sleep events).

**The round split, as numbers.** All three seats at one height, full quorum reachable, nothing committing:

```
21:59:18  no block for 97 rounds at height 19203517
          (round 97, step propose, proposer=2, lock=none)
          quorum reachable with 3 of 3 power (quorum 3)
21:59:35  h 19,203,517  r 113  prevote
22:00:51  h 19,203,517  r 177  propose
```

`lock=none` rules out the F-3 wedge (a seat locked on a block its peers refuse); `3 of 3 power` rules out an absent seat. That leaves divergent round ladders — F-2.

**The regression we shipped.** v0.1.11 added a `consensus` block to `/status`, with one height per peer. The watchdog's parser was greedy (`s/.*"height":\([0-9]*\)/\1/`), correct only while the document held a single height:

```
real height   16,648,540
old parser    16,648,536   ← a peer's height, reported as this node's
new parser    16,648,540   ← grep -o, first match
```

---

## 5. What was ruled out

| hypothesis | why it was rejected |
|---|---|
| relay down / wedged | relay `live=3..4` throughout; frames forwarded steadily (`forwarded` +1.2 M/day) |
| network partition | peer heights kept arriving; the public page was being updated by another host |
| disk exhaustion | 9 % of 3.6 TB used; node directory 937 MB |
| node crash loop | 0 panics in the log; one process up 25 h (`etime 01-01:09:27`) |
| the Pis running a 2-seat committee | superseded: the duplicate explains the same numbers without a config drift, and both Pis reported heights within a few thousand blocks of the one the site was publishing — i.e. of the *other* Mac's view |
| a seat locked on a competing block (F-3) | `lock=none` on the seat that was stalled, and no `lock=` in the stall line |
| a slow disk making replay impossible | after the restart, replay sustained 101 blocks/s for three hours |

---

## 6. Root causes

**RC1 — two nodes, one seat (operational).** Nothing in the system prevents starting a second validator with the same seat index on another machine. Under a 3-of-3 quorum this is worse than a crash: the committee is complete from the relay's point of view, so every local statement about "the network" is a statement about a machine that is not the committee. It also means one validator key signs from two hosts — with held keys that would be a slashable offence; here it only made the diagnostics lie.

**RC2 — `caffeinate -s` is not an idle-sleep cure on this macOS (host configuration).** The assertion was held and the machine slept anyway. The audit's F-1 fix was half-applied: the LaunchAgent change landed, the `pmset` change never did, and the gap between them is exactly where three days of 0.6 % throughput lived.

**RC3 — a diagnostic tool silently measured the wrong number (code, introduced by v0.1.11).** A greedy parser plus a new field in the same document. The failure mode is the dangerous one for an operator tool: it kept producing plausible numbers. It was caught by the test written with the committee-aware watchdog, not by watching the logs.

**RC4 — a round split at the tip does not self-heal within the watchdog's patience (protocol/liveness).** The committee stood at one height for over three hours with full quorum. The documented recovery (`rounds.log` aside, restart) closed it in **under three minutes**, and the committee-aware watchdog would have reached the same decision — but only after 30 minutes, because "peers level" is exactly the case it was taught to wait on.

---

## 7. What fixed it

1. **The duplicate was stopped** — node, watchdog and pusher `bootout` + `disable`, data untouched, plists kept. One seat, one host, enforced by operator discipline.
2. **`caffeinate -s` → `-dims`** in the LaunchAgent, verified by three simultaneous assertions (`PreventUserIdleDisplaySleep`, `PreventUserIdleSystemSleep`, `PreventSystemSleep`).
3. **A clean sync** — 1,099,339 blocks in 3 h 10 m at 101 blocks/s, no sleeps, no restarts.
4. **A `rounds.log` reset at the tip** — moved aside, never deleted; `locks.log` untouched; the seat re-entered at round 0 and the committee converged at 19,206,573.

---

## 8. Action items

| # | item | owner | status |
|---|---|---|---|
| 1 | Never run two nodes on one seat; stop the loser, keep the data | operator | **done** (this incident) |
| 2 | `sudo pmset -a sleep 0 disksleep 0 powernap 0` | operator | **declined 2026-12-04** — see §8.1 |
| 3 | Watchdog: read peers before restarting; first-match height parser; 9-case test suite | code | **done** (PR #60; re-installed from `main` after #62 on this host and both Pis) |
| 4 | Alert when relay `conns` exceeds the committee size — a 4th connection on a 3-seat network *is* the duplicate | code | **done, live** — PR #62; `relay-json.sh` deployed 22:39, `relay.json` now carries `committee` and `over_committee` |
| 5 | Watchdog: treat `lock=none` + level peers + climbing round as the F-2 shape and restart at 10 min instead of 30 | code | **done, live** — PR #62; installed here, operator updated both Pis; 11 test cases |
| 6 | Publish endpoint: seats POST snapshots to the relay with a monotonic height guard, instead of one Mac SSHing into the website directory | code | **done, live** — PRs #61/#62; deployment and proof in §8.2 |
| 7 | `gh auth login` — the token in `~/.config/gh` was invalid, so no PR could be opened from this machine | operator | **done** — #61, #62 and #63 followed |

### 8.1 Why `pmset` was declined, and what stands in for it

The operator's call (2026-12-04): *"I will not set pmset — I don't know how this will affect this mac in the long run."* That is a reasonable objection. `pmset` changes **machine-wide** behaviour permanently — it applies to every session, every battery state, and every future use of a laptop that is not a dedicated node — and its effects are exactly the ones a laptop owner notices (heat, fan, battery drain on a bag).

The protection that actually shipped is the process-scoped one, and it is the one that held:

| mechanism | scope | evidence |
|---|---|---|
| `caffeinate -dims` inside the LaunchAgent | **this node process only**; released the moment the node stops | 0 sleep events over the 3 h 10 m sync, 3 assertions held simultaneously |
| `caffeinate -s` (the earlier version) | same scope, wrong assertions | 426 sleep/DarkWake events in two days; 5.4 blocks/min |
| watchdog F-2 rule | detects the *symptom* and re-enters a stuck seat in 10 min | designed for the shape this incident produced |

So a sleeping Mac is no longer a three-day outage: it is a seat that stalls, is recognised as level-with-no-lock, and is restarted by the watchdog — the self-healing property this project is built around. The residual risk is throughput, not safety: a slept seat wastes rounds until the watchdog acts, and the committee cannot commit without all three seats while it is away.

The assertion can be checked at any time without changing anything:

```sh
pmset -g assertions | grep -E 'Prevent(UserIdleDisplaySleep|UserIdleSystemSleep|SystemSleep)'
# pid NNNN(caffeinate) "com.b10coin.node": PreventUserIdleSystemSleep named: "..."
# pid NNNN(caffeinate) ... : PreventSystemSleep
```

If any of the three disappears while the node is running, the plist has lost its `-dims` and the node is unprotected.

### 8.2 The publish path, deployed and proved

The site no longer depends on any particular machine being awake. The relay — which every seat already dials, and which is the one host that is always up — now owns the file:

| piece | where | what changed |
|---|---|---|
| relay binary | `/usr/local/bin/b10coin-relay` (backup `.bak-2026-12-04`) | 0.1.11 + `--publish-addr 127.0.0.1:7002 --publish-dir …/live` |
| unit drop-in | `/etc/systemd/system/b10coin-relay.service.d/publish.conf` | `ExecStart=` override plus `ReadWritePaths=` (needed under `ProtectSystem=strict`) |
| nginx | `/etc/nginx/sites-enabled/b10coin.com` (backup `.bak-2026-12-04`) | `location = /publish` → `127.0.0.1:7002`, `client_max_body_size 256k` |
| seat pusher | `~/b10coin-node/push-status.sh` (backup `.bak-2026-12-04`) | signs and POSTs; **0** references to `ssh` |

Authentication is **HMAC over the body**, not a bearer token: the endpoint sits behind Cloudflare, whose origin leg may be plain HTTP, and a token in a header would be a secret in the clear on that hop. `X-B10-Signature = HMAC-SHA-256(token, timestamp "." body)`, replay bounded to five minutes, signature bound to the exact bytes — the same property the relay's own gate has always had. The raw token is accepted from loopback only, which is what makes `curl` on the VPS a valid test.

What was actually observed, through the public URL:

```
signed POST of the live snapshot    → {"ok":true,"height":19227510}
wrong signature                     → 401
deliberately stale height 1         → {"ok":false,"reason":"behind","published":19227510,"received":1}
relay journal                       → publish: stored height 19227709 from 127.0.0.1
relay.json                          → conns 3 · live 3 · committee 3 · over_committee 0
site                                → 19,230,576, 2 s old, pusher silent (last push.log write 22:12)
```

The monotonic guard is what makes three publishers safe: a seat that is replaying cannot roll the page backwards, and it says so instead of failing silently.

---

## 9. Lessons

- **Three independent watchdogs were not coordination, they were three copies of the same wrong decision.** The committee-aware rule (`behind` → 15 min; `alone` or `level` → 30 min) is the first version that distinguishes "this seat is stuck" from "the committee is stuck".
- **A monitoring number without a test is a rumour.** The greedy parser survived review and shipped; the only reason it was found within hours is that the fix arrived with nine cases that pin the answer.
- **A diagnostic that says "quorum reachable, nothing commits" is worth more than ten minutes of log-reading.** The P1 instrumentation (`/status` consensus block, `proposer=`, `lock=`) turned a three-hour mystery into a one-line diagnosis.
- **A local measurement is only as good as the assumption that this machine is the committee.** Before believing "peers are ahead", confirm the peers are not *you*.
- **Half-applied fixes look like fixes.** The `caffeinate` half of F-1 held its assertion perfectly and cured nothing, because it asserted the wrong one; the version that holds all three (`-dims`) is what actually cured it, and it needed no system-wide setting at all.
- **A machine-wide fix on a personal machine is the operator's call, not the engineer's.** When the process-scoped equivalent exists, prefer it: it is bounded, reversible with the process, and does not silently change how a laptop behaves two years later.

---

## 10. Closing state

At 2026-12-04 22:43 EET, the network it was supposed to be:

```
height     19,230,576          round 0
seats      19,230,554 · 19,230,557 · 19,230,576     (level)
site       2 s old
relay      conns 3 · live 3 · committee 3 · over_committee 0
```

Seven properties now hold that did not hold on Monday, and each one is tied to evidence rather than intent:

| property | mechanism | proof |
|---|---|---|
| the seat stays awake | `caffeinate -dims` in the LaunchAgent | 3 assertions held; **0** sleep events since 12:57 (9.5 h) |
| the seats are readable | `/status` `consensus` block | `lock=`, `proposer=`, per-peer heights in one second |
| a lock is re-proposable | `lockproof.log` beside `locks.log` | 723 B on disk; `locks.log` never rewritten |
| a stuck committee heals itself | committee rule + F-2 threshold | 11 test cases; 10 min for level-with-no-lock, 15 for behind, 30 for alone/locked |
| the page depends on nobody | seats POST to the relay | §8.2, verified end to end |
| a duplicate seat is visible | `over_committee` in `relay.json` | the exact number this incident ran on for three days |
| the decision is written down | this document | §8.1 |

**What is still unproven**, and should be said plainly:

- the **F-2 threshold has not fired in anger** — it needs a real split with a level committee, and the 10-minute value is a judgement from one incident (3 h dead, 3 min to close), not a distribution;
- the publish path has been exercised by **one publisher at a time**; three seats posting concurrently is protected by design (the guard is a compare-then-rename under the relay's lock) but has not been observed;
- `caffeinate -dims` has held for one long run and one hour since; a macOS update can change what it honours, and the assertion check in §8.1 is the two-second way to find out.

---

## Appendix — commands used

```sh
# stop / start the seat without touching safety state
launchctl bootout  gui/$(id -u)/com.b10coin.node
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.b10coin.node.plist

# the documented round-split recovery (locks.log is NEVER touched)
mv ~/b10coin-node/rounds.log ~/b10coin-node/rounds.log.stall-$(date +%s)

# the publish path, end to end (from a seat)
TS=$(date +%s); SIG=$(python3 -c 'import hmac,hashlib,sys;print(hmac.new(open(sys.argv[1],"rb").read().strip(),sys.argv[2].encode()+b"."+open(sys.argv[3],"rb").read(),hashlib.sha256).hexdigest())' \
      ~/.config/b10coin/relay.token "$TS" chain.json)
curl -sS -X POST -H "X-B10-Timestamp: $TS" -H "X-B10-Signature: $SIG" --data-binary @chain.json https://b10coin.com/publish

# one-second, three-seat view
curl -s 127.0.0.1:8645/status | jq -c '.consensus'

# the duplicate's tell, on the relay
journalctl -u b10coin-relay -n 1 --no-pager | grep -o 'conns=[0-9]* live=[0-9]*'

# the power assertions that actually matter
pmset -g assertions | grep -E 'Prevent(UserIdleDisplaySleep|UserIdleSystemSleep|SystemSleep)'
```
