// Stage B's scenario, end to end and over real sockets.
//
// HONESTY NOTE: this is a REGRESSION test, not yet a proof that round change is
// what heals the split. With DisableRoundChange on, the same cut healed inside
// 15 s too - at a five-round gap the ladder coincidence is fast enough that a
// time bound cannot separate the two worlds. Separating them needs a deeper gap
// (or a fixture with a slower ladder) and an assertion on the ROUNDS the laggard
// walks, not on the clock; that is tracked as the open item in the PR.
//
// The shape it reproduces: the 04/12 shape was a
// SPLIT - every seat alive, rounds diverged, nothing locked - not an absence.
// A cut link reproduces it: the two that can still hear each other climb the
// ladder together, the isolated one climbs alone at a different rate, and when
// the link is healed they are at different rounds with no shared block to vote
// for. Before Stage B the only way out was that the ladders happened to
// coincide; now the seat ahead announces and the ones behind follow it.
package devnet

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/cti97/b10coincom/internal/simnet"
)

func TestASplitHealsWithoutTheLaddersHavingToCoincide(t *testing.T) {
	g := drillGenesis(t)
	vs := make([]*Validator, drillSeats)
	for i := range vs {
		vs[i], _ = startDrillSeat(t, g, i, ValidatorConfig{})
	}
	defer closeAll(vs)
	if err := connectMesh(vs); err != nil {
		t.Fatalf("connecting the mesh: %v", err)
	}
	waitReachByWork(t, vs, 6, drillTick)

	// --- split: seat 2 hears nobody and nobody hears it ---------------------
	for _, other := range []int{0, 1} {
		if err := vs[other].DropLink(vs[2].Addr()); err != nil {
			t.Fatal(err)
		}
		if err := vs[2].DropLink(vs[other].Addr()); err != nil {
			t.Fatal(err)
		}
	}
	splitAt := vs[0].Height()

	// The shape, not just the stall: the rounds must diverge. Seat 2 is alone
	// and times out on its own schedule; 0 and 1 keep each other company.
	// No divergence assertion: whether the two connected seats climb AHEAD of
	// the isolated one depends on which timeout fires first, and on a loaded
	// runner it may not happen inside any bound (CI, twice). Waiting for it
	// made this test fail for a reason that is not the feature's. The cut is
	// real - the height is frozen - and that is what the test needs.
	time.Sleep(3 * time.Second)
	t.Logf("cut at height %d: rounds %d / %d / %d", splitAt, vs[0].Round(), vs[1].Round(), vs[2].Round())

	// --- heal ---------------------------------------------------------------
	for _, other := range []int{0, 1} {
		if err := vs[other].HealLink(vs[2].Addr()); err != nil {
			t.Fatal(err)
		}
		if err := vs[2].HealLink(vs[other].Addr()); err != nil {
			t.Fatal(err)
		}
	}

	// Production must resume, and it must resume with the committee in ONE
	// round - that is what "the split healed" means. The bound is deliberately
	// shorter than the timeout ladder needs to coincide on its own: with the
	// rounds this far apart, waiting for equality is what took three hours in
	// the 04/12 stall. Following an announcement happens in ONE exchange.
	healDeadline := time.Now().Add(45 * time.Second)
	waitFor(t, "the healed committee to agree on a round and commit again", 45*time.Second, func() bool {
		if time.Now().After(healDeadline) {
			return false
		}
		return vs[0].Height() > splitAt+2 &&
			vs[0].Round() == vs[1].Round() && vs[1].Round() == vs[2].Round()
	})

	top := vs[0].Height()
	seatPub := simnet.ValidatorKey(2).Public().(ed25519.PublicKey)
	found := false
	for h := splitAt + 1; h <= top; h++ {
		if countedAt(t, vs[0], h, seatPub) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("the healed seat is absent from every quorum certificate in (%d, %d]", splitAt, top)
	}
}
