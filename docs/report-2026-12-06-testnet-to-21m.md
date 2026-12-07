# The run to 21,000,000: what the three-seat testnet did, what it broke on, and what comes next

| | |
|---|---|
| **Chain** | `b10coin-simnet-3` — fixture committee (keys public by construction), three seats, one relay |
| **Hosts** | seat 0 and seat 1 on Raspberry Pis (separate home networks), seat 2 on macOS (separate network), relay at `93.115.53.244:7001` |
| **Ran** | 2026-11-14 16:56 EET → 2026-12-06 13:49:52 EET |
| **Elapsed** | **21.87 days (524.9 h)** |
| **Blocks** | **21,000,230** — the halving height reached, then the seat was stopped |
| **Average** | **11.1 blocks/s** (healthy rate was 15–16) |
| **Software** | 12 releases, v0.1.0 → v0.1.11; 492 commits |
| **Quorum** | 3 of 3 — every seat was required for every block |

---

## 1. How long it actually ran, and how much of that it was working

At the 15–16 blocks/s the network sustained whenever nothing was wrong, 21 million blocks is **15–16 days of work**. It took **21.9**. Roughly **6 days — a quarter of the run** — went to stalls, sleeps, restarts and two long outages.

That ratio is the headline finding, and it is not a chain failure: it is the measured cost of a 3-of-3 quorum operated by three machines, one of which was somebody's laptop.

| phase | dates | what happened | evidence |
|---|---|---|---|
| launch | 11/14 16:56 → 11/16 ~16:56 | v0.1.1, first multi-host finalisation; ~15 blocks/s | testrun-2026-11-14; height 2,483 at 17:00 |
| first deadlock | 11/16 ~16:56 | chain froze at height **5,797**; transport/dispatch deadlock (nested mutex, leaked reader); three nodes agreed on one head throughout | postmortem-2026-11-16 |
| recovery era | 11/16 → 11/27 | v0.1.7 (round timeout), v0.1.8 (dispatch deadlock), v0.1.9 (majority jump), v0.1.10 (wallet page), v0.1.11 (lock proof) | release list |
| stall cascade | 11/27 → 12/01 | **119 stall events** logged by the watchdog, **68 restart decisions**, 12–33 short stalls a day; the Mac asleep for most of it | stall-watchdog.log |
| audit | 11/30 | F-1…F-6 named; every long stall traced to an **absent seat** (a sleeping Mac), not a split committee | audit-2026-11-30 |
| duplicate seat | 12/04 13:00 | two Macs running seat 2; `conns=4` on a 3-seat network; this node 1.1 M blocks behind, and the public page was being written by the *other* Mac | postmortem-2026-12-04 |
| clean sync | 12/04 18:49 → 21:59 | 1,099,339 blocks at **101 blocks/s**, zero sleeps, zero restarts — the first clean run this setup produced | same |
| round split at the tip | 12/04 21:59 | all seats level, quorum reachable, **3 h 20 m** with nothing committing; closed in 3 minutes by a `rounds.log` reset | same |
| final stretch | 12/05 → 12/06 | 1.8 M blocks in 16 h at ~16 blocks/s — the longest clean stretch of the run | chain.json history |
| halving | 12/06 13:49:52 | height **21,000,230**; seat stopped on request; page frozen | STOPPED-AT-21000000 |

---

## 2. What the network revealed

### 2.1 Liveness: three distinct ways to stop, all now named

- **F-1 — an absent seat.** The dominant cause. A Mac that slept (426 Sleep/DarkWake events in two days; `sleep 1`, `powernap 1` on AC; `caffeinate -s` asserting `PreventSystemSleep` while macOS entered DarkWake anyway) cannot vote, and 3-of-3 means the other two cannot commit either. Symptom: 5.4 blocks/min against ~960 expected, plus 5,000-block bursts every 1–2.5 h as the machine woke.
- **F-2 — a round split.** Reproduced and quantified in the audit: one seat commits *h* alone, the other two come back one round behind and sit there, because with quorum = whole committee the jump evidence is one seat out of three and each stride lands on the leader's last *left* round. Cost: 10–25 s at leader rounds to 30, 87–150 s at rounds 116–171, worst case 226 s; 12–33 a day. On 12/04 it cost **3 h 20 m** because the shape reached the tip with nobody proposing a block anyone would accept.
- **F-3 — the lock wedge (latent, high).** A restarted seat could not re-propose the block it was locked on, because `locks.log` holds the promise but not the block or the polka behind it. A watchdog restart could therefore convert a stall into a permanent halt. Fixed by keeping the evidence **beside** the promise (`lockproof.log`: block bytes + justification + valid round, CRC, exact-length rule, atomic write) — and by writing it once per (height, block), not once per relock.

### 2.2 Operations: the failures that were not the code's

- **Duplicate seat.** Two machines ran seat 2 for hours. The relay showed `conns=4` on a three-seat network; the public page was fresher than this node's own head, because another Mac was publishing it. Every local measurement described a machine that was not the committee. Nothing in the system prevented it — the fix is a rule, plus the `over_committee` field now in `relay.json`.
- **A watchdog that restarted healthy seats.** 68 restart decisions in five days, and its own parser read the *last* `"height"` in `/status` — which, after v0.1.11 added per-peer heights, was a **peer's** height (16,648,536 reported as this node's 16,648,540). The committee-aware rule (behind → 15 min, alone → 30, level → 30, level-with-no-lock → 10) replaced "restart anything that has not moved lately".
- **The page depended on one laptop.** `push-status.sh` SSHed into the VPS from the Mac. When that machine slept, the site aged; when the duplicate Mac existed, the site was being written by a node nobody was looking at. Publishing now goes seat → relay (`POST /publish`, HMAC over the body, monotonic height guard), so the page depends on whichever seat is alive.

### 2.3 Diagnosability: the run's most expensive lesson

- `/status` had no consensus block until v0.1.11. Every stall therefore arrived as "no block for N rounds" with no round, no step, no lock, no proposer, and no per-peer heights — the exact facts that distinguish an absent seat from a round split from a wedged lock.
- The audit's §5 asked for **all three seats' state within the same second** at the next stall. That single change (plus `SIGUSR1` goroutine dumps) is what turned the 12/04 incident from a three-day mystery into a one-line diagnosis.
- The same lesson then bit the test suite: a CI failure that printed `heights [4 4 4 4 4]` and nothing else. PR #64 makes the fixture print height, round, step, reachable power, peer count, refused count and lock per seat on the failure path.

### 2.4 Safety and integrity

- `locks.log` — the double-vote record — was **never** rewritten by any recovery, restart, watchdog or `rounds.log` reset in 21.9 days. Every recovery moved only `rounds.log`.
- The relay gate never let an unauthenticated connection in (`unauthorized=264`, all refused), and the publish endpoint now authenticates the *body* with HMAC so the token never travels through a proxy whose origin leg may be plain HTTP.
- The chain is a **fixture**: the committee's keys are derived from a public seed. It proves the machinery, not the economics — there is no attacker model, no slashing and no cost to equivocation.

### 2.5 Scale: the number this run produced that changes the plan

- Retention is 1.3 M blocks; at 11 blocks/s that is **32.5 hours of history**. A seat that is down for two days can no longer be served by its peers' retained blocks — it must re-sync from genesis, which at 21 M blocks is **14.7 GB** and hours of replay.
- The store costs **~700 bytes/block** (867 MB for the 1.3 M retained) and grows ~600 MB/day at the observed rate.
- Conclusion: **checkpoints and bounded history are no longer an optimisation; they are the precondition for every other experiment.** M7/M8 were planned as "bounded history" and "rotation checkpoints"; this run makes them the next release, not a later one.

---

## 3. What is still open

| item | why it matters now |
|---|---|
| **F-2 round split** | The only liveness fault with no protocol-level fix. The watchdog's 10-minute rule is a workaround; a split at the tip cost 3 h 20 m on 12/04. |
| **Halving at 21,000,000** | The chain stopped 230 blocks after the boundary. The first halved-block reward (50 M → 25 M sparks) has **not been verified on a live block**. This is the first thing to check on restart. |
| **M7/M8 (checkpoints, bounded history)** | Without them a 21 M-block chain cannot be restarted, joined or repaired. |
| **Real keys + slashing** | Fixture keys are public; the duplicate-seat incident is the operational rehearsal for the safety problem real keys create. |
| **CI flake #66** | RT-3 stalled 30 s once in ~30 runs; not reproducible locally in 28 attempts; now self-diagnosing. |
| **Monitoring semantics** | The page shows a rising age, not "the chain is halted". Those are different facts and the page should say which one it is. |

---

## 4. The next stage

### Stage A — make the chain restorable (blocking; next release)

1. **Checkpoints** (M8): a signed, verifiable head that a new seat can start from, with the trust-downgrade path already sketched (`--checkpoint-trust` + max age) explicitly refused by default.
2. **Bounded history** (M7): retention in *time*, not blocks, with pruning that keeps what a checkpoint needs and nothing else.
3. **A restore drill as a test**: "a fresh seat joins a 20 M-block chain and votes within N minutes", run in CI against a checkpointed fixture. This is the test that would have saved the 12/04 sync.

### Stage B — eliminate F-2 at the protocol level

4. **Round-change messages** (explicit `MsgRoundChange{round, prepared…}`): a seat that times out announces the round it has entered, and a seat behind it follows — **with no quorum gate.** The original sketch here said "a seat seeing 2/3 moves there", which cannot fire in the failing shape: with quorum = the whole committee, a split can never produce a quorum of announcements. Moving rounds is free (locks are untouched and nothing commits without a certificate), so the gate would be inert exactly where it was wanted. What stops one seat parking the committee at round 2³² is a **stride bound**: follow only announcements in `(local, local+16]`.
5. **Re-test the 12/04 shape as a scenario**: three seats, one dropped after its precommit, restore the link at round 30/100/400, assert convergence within a bounded number of timeouts.

**Status (2026-12-07).** Items 4 and 5 are implemented and merged as #73–#81. What is *proven*: the message on the wire and its domain separation; the bounded rule as a pure function, at rounds up to 400; a seat that times out announcing the round it entered; a behind seat following it — counted by the engine, not sampled over the wire; a split healing end to end. What is **not** proven: that round change is *necessary* for that heal. A clean cut freezes the height for everyone and the timeout is a function of `(height, round)`, so every seat walks the same ladder and the rounds meet on their own once the link returns — the fixture heals without Stage B. Demonstrating necessity needs the 04/12 shape itself: **asymmetric, lossy delivery**, which the fixture cannot yet produce. Until that seam exists, the report should not claim Stage B removes F-2, only that it removes the *lock-in* a split had.

### Stage C — the economics and the attacker

6. **Real keys** (`--genesis` + `--key`) on the Pis, a key ceremony, and **double-sign protection** (a seat that sees its own key already voted at a height refuses to start — the duplicate-seat incident, formalised).
7. **Slashing** for equivocation, and a test that a duplicated seat is *detected* before it is punished.
8. **Verify the halving**: reward halved, issuance schedule matches, total supply cap 21,000,000 b10 still holds.

### Stage D — the product surface

9. **Wallet/extension against a real keyring** (plan-2026-11-28-wallet): the page exists and the signer exists; what is missing is a chain that stays up long enough to use them.
10. **Faucet + transfers at scale**, with the fee market exercised under halved rewards.

### Stage E — operations as code

11. **Seat lifecycle in one command** (`b10coin seat up|down|status`), so "stop the nodes" is not a paragraph of `launchctl`/`systemctl` ordering.
12. **Alerting with meaning**: relay `conns` vs committee (done), chain height vs wall clock (halted vs stale), round climbing with no lock (F-2 in progress), duplicate-seat detection.
13. **Signed releases** (`B10COIN_RELEASE_SIGN_KEY`), which every release so far has shipped without.

### Stage F — research questions worth a paper-sized effort

14. **Liveness under churn**: what fraction of seats may be absent, for how long, with quorum = whole committee? The run gives real data (26–31 % of wall time lost) to calibrate a bound.
15. **Checkpoint trust**: what does a new seat actually need to believe, and for how long, to be safe? The `--checkpoint-trust` path is the honest admission that this is unsolved.
16. **Fixture vs real committee at scale**: 3 seats is a smoke test; 10 seats with independent operators is where the transport and the round ladder get interesting.

---

## 5. One-paragraph summary

A three-seat, 3-of-3 testnet ran 21.9 days on two Raspberry Pis and a Mac, produced 21,000,230 blocks at an average of 11.1 blocks/s, and reached the halving — but only by spending roughly a quarter of its wall time not producing blocks. It found three liveness failures (an absent seat, a round split, a latent lock wedge), two operational failures (a duplicate seat and a watchdog that trusted a number it had misparsed), and one diagnosability failure that made all of them guesswork for days. It also produced the number that decides the next stage: a 21 M-block chain cannot be restarted, joined or repaired by a peer set that retains 32 hours of history. Checkpoints, real keys, slashing, and round-change messages are the next four releases — in that order.

---

## Appendix — where the numbers come from

| number | source |
|---|---|
| start 2026-11-14 16:56 EET | v0.1.1 published 14:56Z "first usable deployment"; first multi-host finalisation at height 2,483 by 17:00 (`docs/testrun-2026-11-14-three-host-live.md`) |
| end 2026-12-06 13:49:52 EET | last block written; `chain.json` mtime on the VPS |
| 21,000,230 | last published height |
| 11.1 blocks/s | 21,000,230 ÷ 1,889,632 s |
| 15–16 blocks/s healthy | 11/14 run (~15), 12/02 measurement (~14.8), 12/05–06 (~16) |
| 119 stalls / 68 restarts | `~/b10coin-node/stall-watchdog.log`, 2026-11-27 → 12-01 |
| 426 sleep events | `pmset -g log`, two days, postmortem-2026-12-04 §4 |
| 32.5 h retention | 1.3 M blocks ÷ 11.1 blocks/s |
| 14.7 GB full chain | 867 MB retained ÷ 1.3 M blocks × 21 M |
| F-2 costs (10–226 s) | `docs/audit-2026-11-30-live-stalls.md` §F-2 |
