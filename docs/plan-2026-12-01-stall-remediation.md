# Plan: act on the 2026-11-30 live-stall audit

Source: [audit-2026-11-30-live-stalls.md](audit-2026-11-30-live-stalls.md). Its verdict is that the long stalls are **a seat going absent (F-1)**, not a split committee; that the short stalls are a real one-round split that heals itself (F-2); and that a watchdog restart can turn a lock into a permanent halt (F-3, latent but now exercised ~55 times).

## What I confirmed before planning

F-1 is real on this host, and the audit's inference was right about the Mac:

```
pmset -g custom (AC)   sleep 1  disksleep 30  powernap 1  womp 1
pmset -g log           Total Sleep/Wakes since boot at 2026-11-27 07:29: 417
2026-12-01 11:03       DarkWake from Deep Idle … rtc/Maintenance
2026-12-01 11:25       DarkWake to FullWake … due to HID Activity
```

417 sleep cycles in four days, on a machine that is one of three seats in a 3-of-3 quorum. Every sleep is a chain halt; every DarkWake is one block and a stall line. That is the hourly stall, and no consensus change can fix it.

## Phases, in the audit's order

### P0 — stop the Mac from sleeping (host, no code)

- `caffeinate -s` wraps the node inside `com.b10coin.node` (a power assertion tied to the process's own lifetime, so it cannot outlive the node or leak after a crash).
- `sudo pmset -a sleep 0 disksleep 0 powernap 0` — needs the operator, and is the half that also covers the window before launchd starts the node.
- **Acceptance:** `pmset -g assertions` lists a `PreventSystemSleep` held by caffeinate while the node runs; `pmset -g log` shows no `Sleep` entry while the chain is up; the pusher's snapshot age never exceeds one 15 s interval for an hour.

### P1 — make the next stall diagnose itself (code, cheap)

The audit's F-5: the stall line cannot tell a lock wedge from an absent peer, and `/status` has no consensus state at all.

- `/status` gains `consensus`: `height`, `round`, `step`, `lock {height, round, block, has_block}`, and `peers [{seat, height}]`. One `curl` then reads all three seats in the same second — the thing §5 asks the operator to assemble by hand from `rounds.log` and `locks.log`.
- The stall line gains `lock=`, `reachFrom=`, `proposer=`, and the reason it was suppressed until now (`suppressed_by=reachability|syncing|late`).
- `SIGUSR1` writes every goroutine's stack to the log and keeps running.

**Acceptance:** an httptest asserts the new `/status` fields on a live driver; a unit test asserts the stall line carries `lock=`; `kill -USR1` on a running node appends a dump and the process survives.

### P2 — F-3: a restarted seat must be able to re-propose its locked block (code, the real fix)

Today `LockRecord` is `(height, round, blockID)` and `restoreLock` restores the ID alone. A seat that was the only one locked at the stalled height therefore comes back unable to re-propose, prevotes nil on everything else, and with a 3-of-3 quorum no polka can form without it: a permanent halt that only a hand-edited `locks.log` clears.

- Persist, beside the lock, the **locked block's bytes** and the **prevotes that justified it** (the polka), fsynced before the precommit is signed — the same ordering the lock itself uses.
- Restore both on start; the engine re-proposes its locked block with a real `Justification` instead of stranding.
- `locks.log` keeps its fixed-width format and its role as the safety record; the new payload lives in its own append-only file so a corrupt or missing one degrades to today's behaviour rather than breaking the promise log.
- **Acceptance:** an engine test restarts the sole-locked seat with a churning mempool and asserts the height commits within a bounded number of rounds (the audit's repro wedged for 300–900 rounds); the same test passes with the new payload deleted, only slower.

### P3 — watchdog: stop restarting healthy seats (code, after P2)

Every host currently restarts its own seat on "my height has not moved", so an absent Mac restarts two healthy Pis into round 0 — the audit measured that as *slower* than doing nothing (104 s vs 90 s).

- With P1's `/status`, the watchdog can see its peers' heights. Restart only when this seat is **behind** its peers, or when it hears nobody. A seat at the same height as its peers, with an answering RPC, is not restarted.
- Keep 15 minutes until P0 and P2 are deployed; then 5 minutes is safe because a sub-2-minute self-heal is no longer interrupted.

**Acceptance:** a dry-run against a frozen node whose peers are level reports "peers level, not restarting"; the same node with peers ahead reports "restarting".

### P4 — F-2, optional and last

Re-send the round's own proposal and vote on each round timeout (one frame per seat per round), which removes the one-round-behind settling and the lost-frame round cost. The audit warns that timing changes need the split-shape simulator first; this is not a timing change, but it still ships only after the simulator run and a live week at 3 seats.

## Order of work

P0 (today, host) → P1 (diagnostics, small PR) → P2 (the fix, its own PR with the wedge test) → P3 (watchdog, after P2 is deployed) → P4 (optional).

Nothing here touches consensus *timing*, so no split-shape risk: P1 is read-only, P2 only adds durability for a promise the node already made, P3 only decides who restarts.
