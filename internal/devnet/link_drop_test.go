// The seam the 04/12 scenario needs, proved on its own first: a link can be
// CUT and HEALED while the committee is running, and with quorum = the whole
// committee the chain must stall while it is cut and resume when it is healed.
// Stage B does not claim to fix absence - that is the point of this control.
package devnet

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/cti97/b10coincom/internal/simnet"
)

func TestACutLinkStallsTheCommitteeAndHealingItResumes(t *testing.T) {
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

	// Cut seat 2 in both directions: an absence, not a split.
	for _, other := range []int{0, 1} {
		if err := vs[other].DropLink(vs[2].Addr()); err != nil {
			t.Fatalf("dropping seat %d -> seat 2: %v", other, err)
		}
		if err := vs[2].DropLink(vs[other].Addr()); err != nil {
			t.Fatalf("dropping seat 2 -> seat %d: %v", other, err)
		}
	}
	frozen := vs[0].Height()
	// Give the committee several timeouts to fail to commit. One block may
	// still land from work already in flight; a chain that keeps committing
	// here is the defect.
	time.Sleep(2 * time.Second)
	if h := vs[0].Height(); h > frozen+1 {
		t.Fatalf("the committee committed to height %d from %d while a seat was unreachable under a 3-of-3 quorum", h, frozen)
	}

	// Heal, and the chain must move again without a restart.
	for _, other := range []int{0, 1} {
		if err := vs[other].HealLink(vs[2].Addr()); err != nil {
			t.Fatalf("healing seat %d -> seat 2: %v", other, err)
		}
		if err := vs[2].HealLink(vs[other].Addr()); err != nil {
			t.Fatalf("healing seat 2 -> seat %d: %v", other, err)
		}
	}
	waitReachByWork(t, vs, vs[0].Height()+3, drillTick)

	// And the seat that was cut is counted again, not merely synced.
	seatPub := simnet.ValidatorKey(2).Public().(ed25519.PublicKey)
	top := vs[0].Height()
	found := false
	for h := frozen + 1; h <= top; h++ {
		if countedAt(t, vs[0], h, seatPub) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no height in (%d, %d] carries the healed seat's precommit inside a quorum certificate", frozen, top)
	}
}
