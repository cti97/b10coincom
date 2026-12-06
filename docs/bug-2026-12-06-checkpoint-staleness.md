# Bug: a checkpoint older than a peer's horizon is a dead end (2026-12-06)

**Severity** medium · **Found by** the Stage A restore drill (`internal/devnet/checkpoint_restore_test.go`) · **Status** understood; the drill now pins the rule, the operator procedure is written down

## What happens

A seat restored from a checkpoint resumes at the checkpoint's height H and pulls H+1.. from a peer. If any peer has pruned *above* H, that peer refuses (`ErrRangePruned`) and the restored seat cannot catch up: the blocks it needs are exactly the ones the committee dropped.

The drill produced it twice before it was understood:

```
BLOCK_SYNC: a peer asked for heights 60..79, which this node pruned
(it keeps history from height 80). A node behind the horizon must resync
from a peer that still holds those heights, or from a checkpoint at or above 79.
```

The restored seat sat at height 59 with `sync 14/0` (fourteen requests, nothing adopted) while its peers stood at 160 and could not serve a single block below 80.

## Why it is easy to hit

Seats prune **independently**: each horizon is a function of that seat's own head, so at any instant the three bases can differ by a whole epoch. And a prune advances the base by a *whole epoch* at once — 1000 blocks on the live chain, 20 in the drill. So:

- a checkpoint that is fresh when it is read can be below a peer's base a few seconds later, once that peer's head passes `retain`;
- on the live chain with `--retain-blocks 1300000` and ~16 blocks/s, one epoch is about a minute, so the usable window of a checkpoint is roughly one epoch of wall time, not the four-epoch trust bound.

The failure is silent in the way that matters: the restored node starts fine (its checkpoint verifies), reports no error of its own, and simply never votes. The only line is printed by the *peer*, and it is throttled to once per ten minutes.

## The rule

**A checkpoint is usable only while its height is at or above every peer's pruning horizon.** Therefore:

1. stop the committee (or at least every seat that will serve the restored one);
2. take the checkpoint from the seat with the **highest** base — after the stop, so the bases cannot move;
3. restore, then start the committee and let it catch up.

This is exactly what the drill does, and the ordering is not cosmetic: taking the checkpoint before the stop is the race, and taking it from the lowest base is the guaranteed dead end.

## What changed

- `internal/devnet/checkpoint_restore_test.go` — the restore drill (Stage A, item 3) and its control:
  - stop → freshest checkpoint → wipe seat 2 → restart all three → assert the restored seat reaches the committee's head **and its precommit appears in a quorum certificate again** (`countedAt`);
  - the negative twin: the same wipe **without** a checkpoint asks for heights 1..64, is refused, and stays at height 0 — so the recovery is the checkpoint, not some path that would have worked anyway.
- The drill also pins `checkpoint.Height == chain.Base()` on the seat it copies from, so a promoted checkpoint that lags its base fails loudly instead of surfacing 30 s later as a timeout.

## Still open

- **The restored node does not diagnose its own dead end.** The refusal is logged by the peer; the node that cannot sync says nothing. One latched line on the requester ("this node's base is below a peer's horizon; restore from a checkpoint at or above H") would turn a silent stall into a diagnosis. Next task in Stage A.
- **Checkpoint distribution is manual.** Nothing serves a checkpoint to a joining node over the network; an operator copies a file. A signed checkpoint endpoint (or a checkpoint included in the site's snapshot) is the natural follow-up, and it is what makes the "20 M-block chain, new seat in N minutes" claim operational rather than theoretical.
