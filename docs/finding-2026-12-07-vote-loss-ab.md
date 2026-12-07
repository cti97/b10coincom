# Vote loss, round change, and a single run that was noise

**2026-12-07 · corrects the measurement quoted in #83**

## What #83 said

One 30 s run at 1-in-4 vote loss:

| round change | height | rounds | followed |
|---|---|---|---|
| on | 6 → 6 | 25 | 37 |
| off | 6 → 7 | 11 | 0 |

That was read as "following accelerates the ladder and may cost liveness".
It was one run per condition, and it does not survive repetition.

## Five runs per condition, 20 s each, 1-in-4 vote loss

| round change | blocks committed (5 runs) | rounds reached | follows |
|---|---|---|---|
| **on** | 1, 1, 0, 0, 1 → **3** | 13–19 | 20–31 |
| **off** | 0, 0, 0, 1, 0 → **1** | 8 every run | 0 |

Raw:

```
on  : delta=1 rounds=14 dropped=36 followed=20
on  : delta=1 rounds=13 dropped=45 followed=21
on  : delta=0 rounds=19 dropped=44 followed=31
on  : delta=0 rounds=17 dropped=43 followed=27
on  : delta=1 rounds=14 dropped=50 followed=24
off : delta=0 rounds=8  dropped=21 followed=0
off : delta=0 rounds=8  dropped=21 followed=0
off : delta=0 rounds=8  dropped=27 followed=0
off : delta=1 rounds=8  dropped=21 followed=0
off : delta=0 rounds=8  dropped=27 followed=0
```

## What is actually true

1. **The single run was noise.** With five runs each, round change on committed
   *more* blocks than off (3 vs 1 of 5), not fewer.
2. **Following really does accelerate the ladder** — rounds reach 13–19 with it,
   and sit at 8 without it, every time. The mechanism in #83's explanation is
   real; its conclusion was not.
3. **Both worlds are slow under 1-in-4 loss** (3 and 1 blocks in 100 s, against
   ~1 block per round normally). Neither is a liveness win; the comparison at this
   sample size cannot separate them.
4. **Necessity is still unproven.** Nothing here shows round change is *required*
   to recover from a split — only that it does not obviously hurt under loss and
   that it changes where the ladder settles.

## The measurement to run next

Not more of this one. A scenario with a **clear liveness target** — e.g. "commits
within N seconds of the loss stopping" — run 10+ times per condition, comparing
distributions rather than totals. The present harness cannot resolve the
difference it is being asked about, and pretending otherwise is how #83's
paragraph got written.
