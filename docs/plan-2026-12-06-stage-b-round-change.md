# Stage B — round change as a first-class message

Status: plan, not implemented. Stage A (checkpoints, bounded history, the restore drill) is closed: #68–#71.

## The problem, in one paragraph

The 04/12 split had `lock=none`, `quorum reachable with 3 of 3 power`, and rounds climbing about once a second for three hours. Nothing was unsafe — no seat held a lock — but no seat could *tell* another that it wanted to move. Each one escalated its own round on its own timeout, and the round ladder only closes a divergence when the seats happen to land on the same round. The watchdog's 10-minute F-2 rule exists because that accident is not guaranteed. Stage B removes the accident: a seat announces the round it wants, and a seat that sees a quorum at that round moves there.

## What already exists (and why it is not enough)

- `Driver.jumpTarget` (driver.go:136, engine.go:528) escalates the local round on timeout — with a stride below majority attestation, and a full-gap jump on a majority.
- The jump machinery is **blind by design**: one seat's evidence is not a majority when quorum = the whole committee, so a jump is a local bet, not an agreement. That is the right safety posture and the wrong liveness one.
- Evidence of the shape: `docs/postmortem-2026-12-04-duplicate-seat-and-round-split.md` §RC4; the failure text names `quorum reachable … yet nothing commits`.

## Design

### 1. The message

```
MsgRoundChange {
    Height uint64
    Round  uint32
    // PreparedRound is the highest round in which this seat holds a prepared
    // value at Height, and PreparedID its block id; 0/zero when unlocked.
    // It is carried, not acted on by the receiver: it lets a seat that has
    // locked tell whether the announced round can still produce its block,
    // and it is what the scenario test inspects when a split heals.
    PreparedRound uint32
    PreparedID    BlockID
}
```

Signed by the seat's validator key, bound to the chain id and height like every other consensus frame (the existing wire envelope already does this; reuse it rather than inventing a second one).

### 2. When a seat sends one

On entering round `r` by timeout — not on entering by proposal or by a jump — send `MsgRoundChange{Height, r}` to every peer. Rate: once per round entry, so a stuck committee produces one message per seat per timeout, which is the same order as the prevotes it already sends.

### 3. When a seat acts on one

Maintain, per height, the highest round announced by any peer. On receiving a valid
`MsgRoundChange` for a round **strictly above** the local round, and **at most the
local jump stride above it** (`maxRoundEscalation`, the same bound the local timeout
path already uses):

- enter that round immediately, as a jump entry: no proposal is accepted for it
  unless it arrives with the round, and the seat does not wait for a quorum of
  announcements;
- ignore anything beyond the stride. A single seat must not be able to drag the
  committee to round 2³² and park it there (the engine's wrap guard exists for the
  same reason).

**No quorum of announcements is required, and requiring one would be a bug.** Round
movement is not a safety-critical action: a seat that moves still commits nothing
without a quorum certificate, and its lock is untouched, so it prevotes nil at the
new round exactly as it would have at the old one. Requiring a quorum here would
also make the mechanism toothless under this chain's quorum — see §4.

Two rules keep it safe:

- **A round change never clears a lock.** `PreparedRound`/`PreparedID` are untouched
  by this path; the seat's prevote rule at the new round is unchanged.
- **Never move backwards, never move to a round the seat has already voted in.** The
  engine already drops votes for rounds it has left (engine.go:17); the same guard
  applies to announcements.

### 4. The bound this buys, stated honestly

**A split heals in about one timeout.** In the 04/12 shape all three seats were alive
with no lock. Suppose they sit at rounds r, r+1, r+5. The seat at r+5 announces it;
the other two move there (each within one stride of its own round), and the next
proposal at r+5 commits. Before this change each seat only escalated its own round on
its own clock, and convergence depended on the ladder landing on the same round by
accident — the three-hour stall was that accident not happening.

**Quorum = the whole committee is why the announcement must not need a quorum.** With
3 of 3 quorum, two seats' announcements never reach quorum power, so a quorum-gated
rule would do nothing in exactly the shape this stage exists to fix. This is the
design's crux, and it is the opposite of the intuition from quorum < committee systems:
here, following a single bounded announcement is *safer* than waiting for a majority,
because waiting is guaranteed to time out.

**Absence is not fixed by this, and must not be claimed.** With one seat genuinely
gone, no message from the other two can commit anything: quorum is the whole committee.
The F-2 watchdog restart remains the operational answer until a smaller quorum is
designed with its safety argument (Stage C/F).

### 5. The scenario test (report item 5)

`internal/devnet/round_change_test.go`:

1. three seats, normal operation to height H;
2. drop one seat's link *after its precommit* at round 0 of H+1 (a seam that discards one direction, as the 04/12 incident did);
3. restore the link at round 30, then 100, then 400 (three sub-tests, `-short` skips the 400 case);
4. assert the committee commits H+1 within a **bounded number of timeouts** (say 4), and that the healed round is the announced one — not the result of a restart.

The control is the same scenario with round-change disabled (`--no-round-change` or a fixture flag): it must take strictly longer, and may not converge at all — which is what today's code does.

## Order of work

1. Wire type + codec + signature binding, with a round-trip test (no behaviour).
2. Engine state: announcements per round, quorum test, entry path; unit tests for "minority ignored", "quorum moves", "lock untouched".
3. Driver: send on timeout entry; a devnet test that two of three seats move together.
4. The 04/12 scenario test (item 5) and its control.
5. Document the bound honestly in the report's Stage B section: splits heal in one timeout; absence does not.

## What this does not fix

- Quorum = whole committee. An absent seat still stops the chain; the F-2 watchdog restart remains the operational answer until a smaller quorum is designed with its safety argument.
- The economics (Stage C) and the product surface (Stage D) are untouched.

## Status

| step | what | where |
|---|---|---|
| 1 | `MsgRoundChange = 4` on the `Vote` envelope, domain-separated by `Type` | #73 |
| 2 | `roundChangeTarget` — strictly ahead, at most `maxRoundEscalation` (16) | #74 |
| 3 | a timed-out seat announces the round it entered, carrying its lock | #75 |
| 4 | the split heals end to end; the jump, counted by the engine | #78, #81 |
| — | the finding: a clean cut cannot desynchronise seats | #80 |

**Not proven: necessity.** A clean cut freezes the height for everyone, so every seat walks the same ladder and the rounds meet on their own; the fixture heals without Stage B. A control needs asymmetric lossy delivery, which the fixture does not produce yet. The report's Stage B status says this in the same words, so the two documents cannot drift apart.
