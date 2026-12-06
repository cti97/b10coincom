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

## Fixed since

- **The stuck node now diagnoses its own dead end** (PR #69). `maybeCatchUp` latches one line on the requester when a taller peer exists and the pull gained nothing, naming the height, the node's base and the only action that works; `PullRefusedByPrune()` exposes the latch, and the drill's control asserts on it.
- **Checkpoints are served over the node's RPC** (this PR). `GET /checkpoint` returns the horizon checkpoint (or `?at=H` while this node still holds that certificate); `GET /checkpoint` on a node with no pruned history answers 404 with the reason. The bytes are identical to `b10coin checkpoint export --out`, so `--checkpoint` verifies them the same way. A joining seat now does

  ```
  curl -fsS http://seat0:8645/checkpoint -o checkpoint.json
  b10coin node --dir ~/b10coin-node --checkpoint checkpoint.json …
  ```

  instead of an operator copying a file out of another node's data directory. (The RPC binds loopback unless `--http` says otherwise; on a LAN the operator points at the seat's address.)

## Still open

- **Checkpoint freshness is still the operator's judgement.** The endpoint serves what the node holds; nothing tells the operator that the file is older than a peer's horizon, and the *stale* file itself is indistinguishable from a fresh one until a restore stalls. A height/age header on the response, or a `--checkpoint-max-age` check at import, would make "is this file still usable" checkable before the stop.
- **No checkpoint in the published snapshot.** The site's frozen snapshot is a separate path; including a checkpoint there is what would let an outside reader bootstrap, not just a peer on the LAN.
