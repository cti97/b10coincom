// The control #78 could not provide, measured the way the mechanism actually
// shows itself: a seat that HEARS an announcement moves several rounds at once,
// while a seat that only ever times out climbs one round per timeout. The
// staircase and the jump are structural facts; the clock is not.
package devnet

import (
	"sync"
	"testing"
	"time"
)

// traceRounds samples every seat's round until stop closes, keeping only the
// transitions. Sampling can miss a round that lasts less than the period, which
// shortens a jump - it can never invent one, so a jump that survives sampling
// is real.
func traceRounds(vs []*Validator, stop <-chan struct{}) func() [][][2]uint64 {
	var mu sync.Mutex
	// A (height, round) sample, not a bare round: every commit resets the round
	// to 0, and a trace that crosses a height boundary would read that reset as
	// a backwards move and a fresh round as a jump. The first version of this
	// helper did exactly that and reported steps the mechanism never made.
	type sample struct {
		h uint64
		r uint32
	}
	seq := make([][]sample, len(vs))
	record := func(i int, s sample) {
		mu.Lock()
		defer mu.Unlock()
		if n := len(seq[i]); n == 0 || seq[i][n-1] != s {
			seq[i] = append(seq[i], s)
		}
	}
	var wg sync.WaitGroup
	for i, v := range vs {
		wg.Add(1)
		go func(i int, v *Validator) {
			defer wg.Done()
			record(i, sample{v.Height(), v.Round()})
			for {
				select {
				case <-stop:
					return
				default:
				}
				record(i, sample{v.Height(), v.Round()})
				time.Sleep(5 * time.Millisecond)
			}
		}(i, v)
	}
	return func() [][][2]uint64 {
		wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		out := make([][][2]uint64, len(seq))
		for i := range seq {
			for _, s := range seq[i] {
				out[i] = append(out[i], [2]uint64{s.h, uint64(s.r)})
			}
		}
		return out
	}
}

// biggestStep is the largest forward jump any seat made between two observed
// rounds - the number that separates following from ladder-walking.
func biggestStep(seq [][][2]uint64) int64 {
	var best int64
	for _, s := range seq {
		for i := 1; i < len(s); i++ {
			if s[i][0] != s[i-1][0] {
				continue // a different height: the round counter restarted
			}
			if d := int64(s[i][1]) - int64(s[i-1][1]); d > best {
				best = d
			}
		}
	}
	return best
}

// splitRun builds the mesh, splits seat 2 off by five or more rounds, and heals
// it. It returns the seats, the height at the cut, and the rounds when healed.
func splitRun(t *testing.T, disableRoundChange bool) ([]*Validator, uint64) {
	t.Helper()
	g := drillGenesis(t)
	vs := make([]*Validator, drillSeats)
	for i := range vs {
		vs[i], _ = startDrillSeat(t, g, i, ValidatorConfig{DisableRoundChange: disableRoundChange})
	}
	t.Cleanup(func() { closeAll(vs) })
	if err := connectMesh(vs); err != nil {
		t.Fatalf("connecting the mesh: %v", err)
	}
	waitReachByWork(t, vs, 6, drillTick)
	for _, other := range []int{0, 1} {
		if err := vs[other].DropLink(vs[2].Addr()); err != nil {
			t.Fatal(err)
		}
		if err := vs[2].DropLink(vs[other].Addr()); err != nil {
			t.Fatal(err)
		}
	}
	splitAt := vs[0].Height()
	waitFor(t, "the rounds to diverge while the link is cut", 45*time.Second, func() bool {
		a, b := int64(vs[0].Round()), int64(vs[2].Round())
		if a < b {
			a, b = b, a
		}
		return a-b >= 5
	})
	for _, other := range []int{0, 1} {
		if err := vs[other].HealLink(vs[2].Addr()); err != nil {
			t.Fatal(err)
		}
		if err := vs[2].HealLink(vs[other].Addr()); err != nil {
			t.Fatal(err)
		}
	}
	return vs, splitAt
}

// With round change ON, the seats that were behind do not walk the ladder to
// the round the split left them at - they are TOLD it, so at least one seat
// moves several rounds in one observed step.
func TestAHealedSplitShowsAJumpNotAStaircase(t *testing.T) {
	vs, splitAt := splitRun(t, false)
	stop := make(chan struct{})
	collect := traceRounds(vs, stop)

	waitFor(t, "the healed committee to agree on a round and commit again", 45*time.Second, func() bool {
		return vs[0].Height() > splitAt+2 && vs[0].Round() == vs[1].Round() && vs[1].Round() == vs[2].Round()
	})
	close(stop)
	seq := collect()
	step := biggestStep(seq)
	t.Logf("round traces after the heal: %v (biggest forward step %d)", seq, step)
	if step < 2 {
		t.Fatalf("no seat moved more than one round in a step (biggest %d): the heal looks like ladder-walking, not following an announcement", step)
	}
}

// OPEN: the control this test needs is not written. With DisableRoundChange on,
// the same cut did not reach a five-round divergence inside 45 s at all - the
// two sides' ladders moved differently, not merely more slowly - so "expect a
// staircase" was the wrong shape to assert, and asserting it made the test fail
// for a reason nobody had explained. The divergence has to be understood before
// it is asserted; until then this file carries the jump (which the trace shows
// plainly: 6/5 -> 6/6 -> 6/11, following a peer) and nothing else.
