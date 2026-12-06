# A clean cut does not make rounds diverge

**2026-12-07 · finding from the Stage B scenario work · affects the plan's premise, not the code**

## The question

Stage B's scenario wants to reproduce the 04/12 shape — every seat alive, rounds
diverged, nothing locked — and then show that round change heals it, with a
control in which round change is disabled and the split heals more slowly.

The control failed: with `DisableRoundChange` on, the same cut **never reached a
five-round divergence at all** inside 45 s. It was not slower. It behaved
differently.

## What was measured

Three seats over real sockets, `DisableRoundChange: true` on every one, run to
height 6, then seat 2 cut in both directions. Sampled every 500 ms: height, round,
step and peer count.

```
t= 0.5s h=6/6/6 r=0/0/0 step=prevote/prevote/propose peers=1/1/0
t= 2.5s h=6/6/6 r=1/1/1 step=propose/propose/prevote peers=1/1/0
t= 4.5s h=6/6/6 r=2/2/2 step=propose/propose/prevote peers=1/1/0
t= 6.5s h=6/6/6 r=3/3/3 step=propose/propose/propose peers=1/1/0
t= 9.0s h=6/6/6 r=4/4/4 step=prevote/prevote/propose peers=1/1/0
t=11.5s h=6/6/6 r=5/5/5 step=propose/propose/prevote peers=0/1/0
```

Every seat climbs at the same rate. Seat 2 has `peers=0` — the cut is real — and
its round still advances in step with the two that can hear each other.

## Why

The round timeout is a deterministic function of `(height, round)`. A clean cut
freezes the height for everyone (quorum is the whole committee), so all three
seats sit at the same height and enter round *r* at the same wall-clock moment,
however isolated they are. **A symmetric cut cannot desynchronise seats whose
clocks agree and whose timeouts are the same function.**

## What it means for the tests already merged

- **#78 (the split scenario)** heals a divergence that exists *because round
  change is on*: the two connected seats follow each other's announcements and
  thereby climb ahead of the isolated one, which climbs on the raw schedule. It
  is a fair end-to-end regression for the heal, but it is **not** a reproduction
  of the incident's cause, and its header says so.
- **#79 (the jump)** is unaffected: it measures the following mechanism itself —
  `6/5 → 6/6 → 6/11` — which is real regardless of how the split arose.

## What the control therefore needs

The 04/12 divergence did not come from a clean cut. It came from **asymmetric
delivery and load**: some frames arrived late, some arrived at one seat and not
another, and the seats' rounds drifted apart while the height stayed frozen.
Reproducing that needs a seam this fixture does not have:

- a **lossy link** (drop a fraction of vote frames, or every other one), or
- a **delayed link** (hold frames for a random window), applied asymmetrically —
  e.g. seat 0's votes reach seat 1 promptly and seat 2 late.

With that seam the control becomes assertable in the shape it was meant to be:
**without round change, the lost frames leave the seats in different rounds and
nothing brings them together; with it, one announcement does.**

## Status

Open. The seam is the next piece of work; until it exists, Stage B's scenario is
a regression test for the heal and the jump, not a proof that it beats the old
code under the incident's conditions.
