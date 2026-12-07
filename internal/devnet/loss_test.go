// The lossy-delivery seam, and what the fixture does under it. This test
// MEASURES first: it asserts only that the seam really dropped frames, and logs
// the liveness and following numbers a control will have to be written against.
// Baking assertions in before seeing those numbers is how the jump test ended up
// failing on main.
package devnet

import (
	"testing"
	"time"
)

func TestUnderVoteLossTheFixtureStaysAlive(t *testing.T) {
	for _, disable := range []bool{false, true} {
		runLossProbe(t, disable)
	}
}

func runLossProbe(t *testing.T, disable bool) {
	g := drillGenesis(t)
	vs := make([]*Validator, drillSeats)
	for i := range vs {
		vs[i], _ = startDrillSeat(t, g, i, ValidatorConfig{DisableRoundChange: disable})
	}
	t.Cleanup(func() { closeAll(vs) })
	if err := connectMesh(vs); err != nil {
		t.Fatalf("connecting the mesh: %v", err)
	}
	waitReachByWork(t, vs, 6, drillTick)

	for _, v := range vs {
		v.SetVoteLoss(4) // one vote frame in four
	}
	start := vs[0].Height()
	time.Sleep(30 * time.Second)

	var dropped, followed uint64
	for _, v := range vs {
		dropped += v.VotesDropped()
		followed += v.AnnouncementsFollowed()
	}
	if dropped == 0 {
		t.Fatalf("30 s with SetVoteLoss(4) dropped no frames: the seam is not on the path consensus uses")
	}
	t.Logf("lossy 30 s (roundChange disabled=%v): height %d -> %d, rounds %d/%d/%d, dropped %d, followed %d",
		disable, start, vs[0].Height(), vs[0].Round(), vs[1].Round(), vs[2].Round(), dropped, followed)
}
