# Audit: the hourly stalls on the live three-seat chain (2026-11-30)

| | |
|---|---|
| **Chain** | `b10coin-simnet-3`: three seats (seat 0 and seat 1 on Raspberry Pis, seat 2 on the Mac). Quorum is 3 of 3, through one relay at `93.115.53.244:7001` |
| **Code under audit** | `main` at `1e2a12e` (v0.1.10 plus the RT-3 test fix). CI run 46150375725 is green. |
| **Operator's reading** | "The committee is whole but split: a round/quorum divergence, not a missing seat. The majority jump cannot help." |
| **Verdict** | **Mostly not supported.** The long stalls, the ones that run until the watchdog fires, show the signature of **a seat going absent**, most likely the Mac. We caught one live today: the Mac went silent at the moment the chain stopped. The shorter stalls come from a real round split that does heal by itself: one seat ahead of two, a confirmed mechanism that clears in about 10–150 s. Separately, the watchdog can turn a lock into a **permanent** halt. That defect is known, but the watchdog now exercises it about once an hour. |

## 1. Method

Four investigation tracks ran in parallel against `1e2a12e`. Each was then checked by an independent adversarial verifier that re-read the code, tried to refute every claim, and re-ran the decisive tests in fresh containers. Everything ran in Docker (`golang:1.27.3-bookworm`), from a clone of the read-only repo.

| Track | What it did |
|---|---|
| Lock | Engine-level tests with real `Engine` and `Driver` code, a three-engine lossy harness, and 400-height soaks at 1 %, 5 % and 20 % loss |
| Rounds | Deterministic `jumpTarget` tests, and a three-engine discrete-event simulator with the production timing (2 s + 0.1 s·r, 50 ms ticks): 220 trials per split shape, plus 16 simulated hours of a live-shaped network |
| Transport | The real relay and validators with frame-aware fault proxies; a real-binary Docker run (blackhole, `docker pause` up to 90 s, relay restart, link hard-close, watchdog-style restart); `-race` unit tests |
| Live-shaped repro | The real binaries on the real topology (3 seats, one token-gated relay), 6 impairment profiles, 45–82 min each (5.6 seat-hours): netem loss and latency, one-way loss, pauses up to 150 s, CPU throttling. A sampler read **all three seats' height, round and lock once a second**, taking round and lock from the tail of `rounds.log` and `locks.log`. |

In addition, I polled the public snapshots (`/live/chain.json` and `/live/relay.json`) every 15 s from 20:08 UTC onward. One stall happened inside that window (§3).

What I could **not** see: the nodes' own logs, `stall-watchdog.log`, `rounds.log.stall-*`, the Pis' stall lines, and the relay journal. My SSH to the relay host was refused, and the Mac and the Pis are not reachable from here. The live operator data below is what the operator reported, plus the public snapshots.

## 2. Findings

### F-1 (high). The long stalls are a seat going absent, not a split committee

**Evidence 1: the watchdog's own numbers.** Today's Mac restarts logged `stalled 2810s` (08:55) and `stalled 2010s` (12:25). `stall-watchdog.sh` cannot produce those values while it runs every 60 s against an RPC that answers:

- After every restart it writes `prev_since = last_restart = now`.
- It refuses to restart again until 1800 s have passed (the cooldown), and it logs a `waiting` line on every check in between.
- So with the RPC answering, the logged value is at most `max(900, 1800) + 60 = 1860 s`. That holds whether the stall started fresh or inside a cooldown left by a previous height.

A value of 2810 s therefore means one of two things for about 950–1900 s of the stall: launchd did not run the check, or the check ran and found **the RPC unreachable**. In that case the script exits without touching its state, by design: "a dead RPC is a dead process … the supervisor's job". Both mean the Mac seat was asleep, frozen or offline. With quorum at 3 of 3, an absent seat *is* a chain halt. Only the 19:13 restart (`959s`) fits the normal cadence.

**Evidence 2: today's live stall (§3).** The Mac's status pusher, which `curl`s the local RPC every 15 s and pushes to the VPS, went silent at exactly the moment the chain stopped and stayed silent for 17 minutes. Relay traffic fell to HELLO level, and one of the relay's three connections closed about 3 minutes in.

**What the operator's stall line does and does not show.**

- `quorum reachable with 3 of 3` only means this seat **received** fresh signed HELLOs from both peers within the last ~2 s (`internal/devnet/stall.go`, `stallQuorum`).
- It does **not** check the peers' heights. A peer parked a height behind still counts.
- It is blind to this seat's **outgoing** path. A Mac whose sends do not arrive, but which still hears the Pis, prints exactly this line, while the Pis print `UNREACHABLE`.
- Nobody has looked at the Pis' lines for the same heights.

**Live-shaped repro: the real binaries never produced a long stall by themselves.**

- 53 freezes of 15 s or more were injected across 5.6 seat-hours. **None** occurred without an injected fault.
- **None** needed a restart.
- Every freeze cleared within 25 s of the fault ending, or within 58–95 s in the F-2 shape. That includes a 600 s pause at round 91.
- **The 15–47 minute live stalls are faults that last 15–47 minutes.** The protocol does not stretch a short fault into one.

**What this does not exclude.**

- A fault held inside the node process that a restart clears: a stuck catch-up pull, a driver parked by `appendRefused` (`internal/consensus/driver.go:752`), or a send path stalled inside the process.
- Netem cannot model these, and they have the same outside shape. The verifiers kept them as **PLAUSIBLE**.
- The decisive data is the un-elided stall lines from all three seats, plus `pmset -g log` on the Mac (§5).

### F-2 (medium). The real round split: one seat commits alone, and the other two settle one round behind it

Reproduced on the real topology three times. The verifier confirmed it on the real `Driver.Tick`, `Engine` and `jumpTarget` path at production timeouts.

1. One seat loses its uplink after sending its precommit. It collects the other two precommits and commits height *h* **alone**, then climbs the ladder at *h+1* by itself.
2. When the link returns, the other two pull *h* and start *h+1* at round 0.
3. Their jump evidence is one seat out of three, which is not a majority, so they move in 16-round strides (`jumpTarget`, `internal/consensus/engine.go:530`).
4. Each stride stops at the leader's last **attested** round. That is the round it just *left*, because the nil prevote for round *r* is cast only on leaving *r*.
5. The followers therefore sit **exactly one round behind** (captured live in the repro: 30/30/31, then 31/31/32 …). They stay there until the leader is proposer of its current round, because its own-block prevote attests the round it is in.

**Cost:** about 10–25 s at leader rounds up to 30, 25–62 s at rounds 33–91, and 87–150 s at rounds 116–171. With 1–3 % loss the worst case was 226 s.

**It never wedges.** It is the most likely source of the frequent short stall lines (12–33 a day). It is not the source of the ~3 a day that reach the watchdog.

Two related weaknesses were confirmed:

- **R2.** With quorum equal to the whole committee, the bar is 1. The majority branch of d24a2ea only fires when **both** leaders' highest votes sit at the *same* round; otherwise it falls back to the stride. The commit message and comment overstate it.
- **R3.** After any jump, a seat restarted at round 0 takes about 11, 35 and 145 s on average to rejoin at rounds 30, 100 and 400, not "seconds". The out-of-window proposal for the leaders' current round is dropped and never resent.

### F-3 (high, latent). A watchdog restart can halt the chain permanently

This is the C-2 residual already recorded in [audit-2026-10-06-fix-verification.md](audit-2026-10-06-fix-verification.md) (open item 5). The watchdog now exercises it about 55 times on the Mac alone.

- **What a lock record holds:** `LockRecord` stores only `(height, round, blockID)`. `restoreLock` (`internal/consensus/engine.go:368`) restores the ID, without the block bytes or the votes that justified the lock.
- **Why the restarted seat is stuck:**
  1. A seat that was the **only** one locked at the stalled height comes back from a watchdog restart (`locks.log` kept) unable to re-propose its locked block.
  2. It prevotes nil on every other block.
  3. With a 3-of-3 quorum, no other polka can ever form without it.
- **The only way out:** B's original builder must rebuild the identical block, which needs the same mempool selection.
- **Reproduced at engine level, independently by two verifiers:** with transaction churn there was **no commit in 300–900 rounds**, across three further restarts, including restarts of the unlocked seats.
- **Soak with a restart at a random moment, seat 2 non-reproducible:**

  | Loss | Sole-locked at restart | Wedged |
  |---|---|---|
  | 5 % | 4 | 4 |
  | 20 % | 22 | 22 |
  | 0.025 % (the live loss rate) | 0 | 0 |

**Why it has not fired yet:** on today's empty-block chain the builder usually rebuilds B byte for byte, and at the live loss rate a sole lock at the moment of a restart is rare.

**What makes it likelier:** transactions (the wallet work makes them likely), or more frequent restarts. Moving the watchdog to 5 minutes would make the restarts more frequent.

**What would show it:** repeated `restarting` lines at the **same** height in the watchdog log, 1800 s apart.

**Fix:** persist the locked block's bytes and its polka with the lock record, and restore them.

### F-4 (refuted). Lost frames, pruned votes and lock divergence

- **Lock / proof-of-lock, with all seats in step.**
  - With a 3-of-3 quorum, a lock always carries its proof. The re-proposal carries the round-*r* prevotes in its `Justification`, and these are checked in a fresh `VoteSet`, so `pastVoteRounds=4` pruning plays no part.
  - A lost vote that leaves one seat locked clears the first time that seat is proposer, typically within 1–3 rounds.
  - 400 heights at each of 1 %, 5 % and 20 % loss: zero wedges; worst cases 7, 10 and 42 rounds.
  - A proposer draw that misses the locked seat for 30 rounds happened about once in 60,000 trials.
- **Equal rounds, nil prevotes, "3-of-3 has no slack".**
  - Once all three seats share a round, the commit followed within one round in every run, 100+ simulator runs and every live-shaped freeze included.
  - With no slack, a lost vote costs **that** round, and the next round retries. That makes the chain slower, but it never stalls it.
- **Majority jump misfiring.** It does what d24a2ea says. What remains is the design gap in F-2.
- **Transport and relay.** All of these were refuted:
  - The dispatch deadlock (RC-1) has not come back: `-race` is clean, and `dispatch` checks `c.dead` before and after the lock.
  - Relay drops on live links: every live-link drop counter is 0.
  - Clock or timestamp checks: there is no wall-clock check, and the rule is `timestamp == parent+1`.
  - Per-seat clock skew: refuted in the simulator.
- **The relay counters say nothing about live links.** `dropped_on_close` (4,543) and `dropped_reap` (2,670) count **frames abandoned at a teardown**, not events. A reap needs a receiver that has drained nothing for 30 s. That is evidence of seats going absent, which is consistent with F-1, not of loss on live links.

### F-5 (low). Diagnosability gaps that made this audit guesswork

- **The stall line prints no lock state.** Adding `lock=rN:<id> proof=<bool>` would make a lock wedge (F-3) obvious in one line.
- **`step propose` carries no information.** The line samples on the first tick of a round, so it always reads `propose`.
- **The line's round count depends on suppression it does not report.**
  - Stepping from round 0 with steady reachability, the line prints at **round 12**.
  - A line at round 30 means it was suppressed until about round 22. There are three possible reasons: reachability lapsed and `reachFrom` reset, `stallSyncing` was set because a peer announced a higher head, or the seat entered the height late and jumped.
  - The line should say which.
- **`/status` has no round, step or lock,** and there is no goroutine-dump endpoint. Item 6 of the 11-16 postmortem is still open. The only way to read all three seats at the same instant is the tail of `rounds.log` (§5).
- **The `Driver.flush` comment promises a retransmit that does not exist** (`internal/consensus/driver.go:718`). Nothing is ever re-sent, and the round timeout is the only recovery. The comment misleads anyone reasoning about frame loss.
- **The node's 128-slot write queue drops when it is full** (`internal/transport/tcp/tcp.go:125`, counted as `qdrop=`). It is the one drop point on the live path that was not excluded. Sustained loss of about 50 % keeps the line at `reachable 3 of 3` and stops every commit. Its counter is in the part of the line the operator cut.

### F-6 (low). Watchdog behaviour worth changing

- **Every host restarts its own seat on its own.** For the F-2 shape, restarting a **follower** brings it back at round 0 behind two seats in different rounds. That is a sub-majority, so it re-pays the full 16-stride climb: 104 s, against 90 s with no restart. Restarting the **leader** is only marginally better unless it happens at reconnect.
- **"Restart at round 0, converge in seconds" is no longer how it behaves.** See R3.
- **On 5 minutes instead of 15:**
  - F-2 heals in at most about 150–226 s, so a 5-minute threshold rarely interrupts a self-heal.
  - It would **not** shorten any F-1 stall. Those are an absent seat, and the watchdog either cannot run or deliberately leaves an unreachable RPC alone.
  - It triples the exposure to F-3.
  - **Fix F-3 first**, and fix the Mac's availability (§4), before shortening the threshold.

## 3. The live stall we caught: 2026-11-30, 21:38 UTC

Polled from the public snapshots. `pushed` is the Mac pusher's `updated` field. `fwd` is the relay's `forwarded` counter, which the VPS cron publishes once a minute.

```
21:37:42  h 15,630,893  pushed 21:37:26  conns 3  fwd/min ≈ 14,000   (healthy, 15.5 blk/s)
21:38:21  h 15,631,138  pushed 21:37:58  conns 3                       <- last push
21:39     same          same             conns 3  +6,398
21:40     same          same             conns 3  +564                 (HELLO-level traffic)
21:41     same          same             conns 2  +396                 <- one seat's link gone
21:42-21:54 same        same             conns 2  ≈ +255/min
21:55:22  h 15,631,345  pushed 21:55:05  conns 0                       <- Mac pushes again
21:56:11  h 15,631,345  pushed 21:55:54  conns 1                       <- last push of this wake
21:58:23  same          same             conns 3
21:59:12  same          same             conns 2
22:12:55  h 15,631,346  pushed 22:12:33  conns 2                       <- ONE block, ONE push, then silent again
```

Past 22:13 UTC the chain is still effectively halted. It has advanced **one block in 35 minutes**, and only at the moment the Mac briefly pushed again.

**How to read it.**

- **The Mac stopped pushing at the moment the chain stopped.** The pusher exits silently when `curl 127.0.0.1:8645/status` fails, and nothing runs at all if the Mac is asleep. Either the Mac's network went, the Mac slept, or its node stopped answering. All three mean seat 2 was absent.
- **The chain did not advance during the silence.** The next push is only 207 blocks higher, about 13 s at 16 blocks/s. That fits the chain running on for one more pusher interval after the last push, and then halting at about 15,631,345 when seat 2 went.
- **Relay traffic fell to the level of two seats exchanging HELLOs,** and one connection closed about 3 minutes in. That is the Mac's socket being torn down.
- **All connections dropped at about 21:55,** roughly 900 s plus one 60 s check after the halt. That matches **every host's watchdog firing at about the same time**: the Pis restart their healthy seats too, because each one only sees "my height has not moved".

- **The Mac's activity comes in short bursts.** It pushed for about 50 s at 21:55, then once at 22:12, then nothing. That is how macOS **DarkWake / Power Nap** looks: the machine wakes briefly for maintenance, then sleeps again. Each wake lets the committee finish a block or so, which is the same "one block per restart" fingerprint as on 11-16.

This one event fits F-1 and nothing else. It is **not** a whole committee split by round. The relay never lost the Pis, and it carried their traffic the whole time.

## 4. Recommendations, in order

1. **Prove or kill F-1 on the Mac.** This costs minutes and needs no code.
   - Run `pmset -g log | grep -E ' (Sleep|Wake|DarkWake) '` and compare it with the stall windows. Those are 08:08–08:55 and 11:51–12:25 in the operator's local time, and 21:38 UTC onwards (§3), which is 23:38 EET.
   - Run `grep -E 'rpc unreachable|restart' stall-watchdog.log` on all three hosts.
   - If the Mac is sleeping or napping: `sudo pmset -a sleep 0 disksleep 0` on AC power, wrap the node in `caffeinate -s`, and turn off App Nap for it.
   - A 3-of-3 committee cannot have a seat on a laptop that sleeps.
2. **Fix F-3 before anything else touches the watchdog.** Persist the locked block's bytes and its polka with the lock record (audit 2026-10-06, item 5). Add an engine test: restart the sole-locked seat with a churning mempool, and assert that the height commits.
3. **Make the next stall diagnose itself.** All cheap:
   - Add `lock=`, `reachFrom`, ms since the height started, the round's proposer, and per-type receive deltas to the stall line.
   - Add round, step and lock to `/status`.
   - Add a `SIGUSR1` goroutine dump that keeps the process running.
4. **Watchdog.**
   - Keep the 15-minute threshold until (1) and (2) are done.
   - Then make the restart decision committee-aware: restart only the seat that is **ahead** or the one that is absent, never all three.
   - At minimum, a host whose peers are at the same height and whose own RPC answers should not restart a healthy seat.
5. **F-2, optional.** Re-send the current round's own proposal and vote on each round timeout. That costs one frame per seat per round and removes both the lost-frame round cost and the one-behind settling. The investigators prototyped two timing-only fixes: one made convergence slower, and the other caused permanent non-commits in 1–3 of 20 three-way splits. Any change to round timing needs the split-shape simulator run before it ships.
6. **The protocol decision the operator raised (3-of-3 has no slack)** does not explain these stalls, but it is why F-1 is a halt and not a slowdown. A fourth seat that is always on would turn "the Mac is absent" into "the chain runs at 3 of 4".

## 5. What to capture at the next stall (all three hosts, within the same second)

```sh
date -u +%T.%N
curl -s 127.0.0.1:8645/status                            # height
tail -c 28 "$DIR/rounds.log" | od -An -tx1               # bytes 12..19 = height, 20..23 = current round (big-endian)
tail -c 48 "$DIR/locks.log"  | od -An -tx1               # lock at this height, and on which block
grep 'no block for' <node log> | tail -1                 # the FULL line: peers h=, tallies, frames sent/recv, qdrop=
```

On the Mac, also run `pmset -g log | tail -50`.

| What you see | What it means |
|---|---|
| Same height, two seats at round R and one at R+1, a recent link blip | F-2 (heals in seconds to minutes) |
| One seat's RPC dead, its HELLOs missing in the others' lines, the Pis print `UNREACHABLE` | F-1 |
| A `locks.log` record for the height on exactly one seat, tallies `nil=1 ids=[X:2]` in every round | F-3: do **not** restart it again; remove that lock record by hand |
| Every round equal, `recv` frozen while `hello recv` rises, or `qdrop>0` | A delivery fault inside the process (F-5): send a goroutine dump before restarting |

The 55 `rounds.log.stall-*` backups on the Mac already hold each pre-restart (height, round) sequence. Steps of +1 against large gaps show whether jumps were happening, so this history can be checked today.

## 6. Evidence

The run logs are in the audit scratch area, one directory per track: `lock/`, `rounds/`, `transport/`, `repro/`, each with a `verify/` subdirectory. The decisive files:

- **Lock:** `lock/run2.log`, `lock/verify/vrun1.log` (F-3 wedge, F-4 soaks); `rounds/verify/v_lock_wedge.log` (F-3, independent).
- **Rounds:** `rounds/verify/v_out_converge.log`, `v_det_tests.log` (R2, R3).
- **Transport:** `transport/verify/exp1..3`, `race-unit-tests.log`.
- **Repro:** `repro/logs/freezes-summary.txt` (53 freezes), and the F-2 traces `repro/verify/trace-D99.log`, `sweep.log`, `seeds-drop0.log`.

- **Live snapshots:** `live/samples.log`, one line per 15 s from 20:08 UTC, holding chain height, push time, relay conns/live/forwarded/drops.

Each track removed every container, network and volume it created. The host repo was not modified.

## 7. Limits

- No access to node logs, watchdog logs, the relay journal or the Pis. The live part rests on the operator's numbers and the public snapshots.
- F-1's "most likely the Mac" is inferred from the pusher going silent and from the watchdog arithmetic. `pmset` and the watchdog logs settle it.
- The repro ran at 1.6–8.4 blocks/s under impairment, against 16 live. A per-height trigger with no fault would be under-sampled by about 10×.
- Netem does not model Mac sleep with wall-clock jumps, NAT expiry, Wi-Fi roaming, or a send path stalled inside the process.
