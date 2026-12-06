// The restore drill (Stage A, item 3): a wiped seat must rejoin a committee
// whose history has been PRUNED, and must be counted again.
//
// The chain-level recovery is already proven elsewhere
// (TestAWipedNodeRecoversFromACheckpointToTheSameHeadAndRoot): a directory that
// holds only a checkpoint opens to the same head and state root. What was never
// proven is the NETWORK consequence - that the restored seat can then play its
// part in the committee, which is the only thing an operator cares about at
// 3 a.m. This file is that proof, and its negative twin.
package devnet

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cti97/b10coincom/internal/consensus"
	"github.com/cti97/b10coincom/internal/genesis"
	"github.com/cti97/b10coincom/internal/simnet"
)

const (
	drillSeats  = 3
	drillEpoch  = uint64(20)
	drillRetain = 4 * drillEpoch // exactly the retention floor: 4 epochs
	drillTarget = 8 * drillEpoch // four prunes' worth of chain
	drillTick   = 150 * time.Millisecond
	// drillCatchUp is how long a restored seat may take to reach the head it
	// missed and be counted. It spans a BLOCK_SYNC round trip through peers
	// that are themselves stalled waiting for this seat, so it is expressed in
	// work-waits rather than seconds (see workWait's comment).
	drillCatchUpBlocks = 4
)

func drillGenesis(t *testing.T) *genesis.Genesis {
	t.Helper()
	g := genesis.Devnet()
	g.ChainID = "b10coin-checkpoint-drill"
	g.Params.ChainID = g.ChainID
	g.Params.EpochBlocks = drillEpoch
	g.Params.CommitteeSize = drillSeats
	vals := make([]genesis.Validator, drillSeats)
	for i := range vals {
		vals[i] = genesis.Validator{
			PubKey: simnet.ValidatorKey(i).Public().(ed25519.PublicKey),
			Power:  g.Params.MinStakeSparks,
		}
	}
	g.Validators = vals
	return g
}

func startDrillSeat(t *testing.T, g *genesis.Genesis, seat int, cfg ValidatorConfig) (*Validator, string) {
	t.Helper()
	if cfg.Dir == "" {
		cfg.Dir = filepath.Join(t.TempDir(), "seat")
	}
	dir := cfg.Dir
	cfg.Genesis = g
	cfg.Key = simnet.ValidatorKey(seat)
	cfg.Listen = "127.0.0.1:0"
	if cfg.TickEvery == 0 {
		cfg.TickEvery = drillTick
	}
	v, err := StartValidator(cfg)
	if err != nil {
		t.Fatalf("starting seat %d: %v", seat, err)
	}
	return v, dir
}

// TestARestoredSeatRejoinsAPrunedCommitteeAndIsCounted is the drill.
func TestARestoredSeatRejoinsAPrunedCommitteeAndIsCounted(t *testing.T) {
	g := drillGenesis(t)
	vs := make([]*Validator, drillSeats)
	dirs := make([]string, drillSeats)
	for i := range vs {
		vs[i], dirs[i] = startDrillSeat(t, g, i, ValidatorConfig{RetainBlocks: drillRetain})
	}

	if err := connectMesh(vs); err != nil {
		t.Fatalf("connecting the genesis mesh: %v", err)
	}
	waitReachByWork(t, vs, drillTarget, drillTick)

	// The chain must actually be pruned before this test proves anything: a
	// seat that still holds block 1 could be caught up from genesis, which is
	// the path this test exists to rule out.
	waitFor(t, "every seat to prune its history", workWait(drillRetain/drillEpoch+2, drillTick), func() bool {
		for _, v := range vs {
			if v.Chain().Base() == 0 {
				return false
			}
		}
		return true
	})
	if _, err := vs[0].Chain().BlockAt(1); err == nil {
		t.Fatalf("block 1 is still readable after pruning: the drill cannot prove anything")
	}
	// THE COMMITTEE IS STOPPED FIRST, and only then are the bases read.
	// Restoring while the peers keep producing is a race the checkpoint loses:
	// a peer prunes another epoch the moment its head passes `retain`, so a
	// base that was the maximum when it was read can be below a peer's horizon
	// by the time the seat starts - and then the blocks it needs are gone from
	// every peer. A real restore follows a stop (a cluster restart, a dead
	// site), so the drill does too. Stopping also freezes the bases, which is
	// what makes "the freshest checkpoint" a well-defined choice below.
	peersHead := uint64(0)
	for i, v := range vs {
		if h := v.Chain().Height(); h > peersHead {
			peersHead = h
		}
		if err := v.Close(); err != nil {
			t.Fatalf("stopping seat %d before the restore: %v", i, err)
		}
	}

	// The FRESHEST checkpoint, not seat 0's. Seats prune independently - each
	// one's horizon is a function of its own head - so at any instant their
	// bases can differ by a whole epoch, and a file taken from the lowest base
	// is below a peer's horizon: the restored seat would ask for heights that
	// peer has already dropped and could never catch up. An operator restores
	// from the newest file; so does this drill.
	base, cpSeat := uint64(0), 0
	for i, v := range vs {
		if b := v.Chain().Base(); b > base {
			base, cpSeat = b, i
		}
	}

	cpPath := filepath.Join(dirs[cpSeat], consensus.CheckpointFileName)
	cpBytes, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("seat %d pruned to %d but left no checkpoint to restore from: %v", cpSeat, base, err)
	}
	// The file must speak for the SAME horizon the chain pruned to. When it
	// lags - a checkpoint from an earlier pass - a seat restored from it is
	// behind the committee's own horizon and can never catch up, because the
	// blocks it needs are exactly the ones the committee dropped. That failure
	// looks like a stall, not like a stale file, so the drill pins the
	// invariant here rather than discovering it 30 seconds later as a timeout.
	cp, err := consensus.DecodeCheckpoint(cpBytes)
	if err != nil {
		t.Fatalf("the checkpoint on disk does not decode: %v", err)
	}
	// Chain.Base() IS the checkpoint's height (the horizon heights above which
	// history is retained), so the invariant is equality, not off-by-one.
	if cp.Height != base {
		t.Fatalf("checkpoint height %d does not match the chain's base %d: a seat restored from this file would be at the wrong horizon",
			cp.Height, base)
	}

	// THE COMMITTEE IS STOPPED FIRST. Restoring a seat while its peers keep
	// producing is a race the checkpoint loses: the peers' horizon advances by
	// a whole epoch the moment their head passes `retain`, so a checkpoint that
	// was fresh when it was read can be below their base by the time the seat
	// starts - and then the blocks it needs are gone from every peer. A real
	// restore follows a stop (a cluster restart, a dead site), so the drill
	// does too.

	vs[0], _ = startDrillSeat(t, g, 0, ValidatorConfig{Dir: dirs[0], RetainBlocks: drillRetain})
	vs[1], _ = startDrillSeat(t, g, 1, ValidatorConfig{Dir: dirs[1], RetainBlocks: drillRetain})
	restored, _ := startDrillSeat(t, g, 2, ValidatorConfig{
		Dir:          dirs[2],
		RetainBlocks: drillRetain,
		Checkpoint:   cpBytes,
	})
	if got := restored.Chain().Base(); got != base {
		t.Fatalf("the restored seat resumed from base %d, not the checkpoint's %d: it did not adopt the file", got, base)
	}

	all := []*Validator{vs[0], vs[1], restored}
	defer closeAll(all)
	if err := connectMesh(all); err != nil {
		t.Fatalf("connecting the restored committee: %v", err)
	}

	// 1. It catches up to the committee.
	waitFor(t, "the restored seat to reach the committee's head", workWait(drillCatchUpBlocks, drillTick), func() bool {
		h := restored.Height()
		if h < peersHead {
			return false
		}
		for _, v := range all {
			if v.Height() > h {
				return false
			}
		}
		return h > base
	})

	// 2. And it is COUNTED again: some height above the checkpoint carries its
	// precommit inside a quorum-reaching certificate. A height that moved
	// proves catch-up; only the certificate proves it is a member again.
	seatPub := simnet.ValidatorKey(2).Public().(ed25519.PublicKey)
	waitFor(t, "the restored seat's precommit to be counted", workWait(drillCatchUpBlocks, drillTick), func() bool {
		top := restored.Height()
		for h := base + 1; h <= top; h++ {
			if countedAt(t, vs[0], h, seatPub) {
				return true
			}
		}
		return false
	})
}

// TestAWipedSeatWithoutACheckpointCannotCatchUp is the control.
//
// Without the checkpoint the seat starts at height 0 and asks its peers for
// block 1 - which pruning has removed. It must stay put. This is the half that
// makes the test above mean something: the recovery is the checkpoint, not some
// other path that would have worked anyway.
func TestAWipedSeatWithoutACheckpointCannotCatchUp(t *testing.T) {
	g := drillGenesis(t)
	vs := make([]*Validator, drillSeats)
	dirs := make([]string, drillSeats)
	for i := range vs {
		vs[i], dirs[i] = startDrillSeat(t, g, i, ValidatorConfig{RetainBlocks: drillRetain})
	}
	defer closeAll(vs)

	if err := connectMesh(vs); err != nil {
		t.Fatalf("connecting the genesis mesh: %v", err)
	}
	waitReachByWork(t, vs, drillTarget, drillTick)
	waitFor(t, "seat 0 to prune its history", workWait(drillRetain/drillEpoch+2, drillTick), func() bool {
		return vs[0].Chain().Base() > 0
	})

	wiped := vs[2]
	if err := wiped.Close(); err != nil {
		t.Fatalf("closing the seat to be wiped: %v", err)
	}
	if err := os.RemoveAll(dirs[2]); err != nil {
		t.Fatalf("wiping the seat directory: %v", err)
	}

	bare, _ := startDrillSeat(t, g, 2, ValidatorConfig{RetainBlocks: drillRetain})
	defer bare.Close()
	if got := bare.Chain().Base(); got != 0 {
		t.Fatalf("a seat started without a checkpoint reports base %d, want 0", got)
	}
	if err := bare.Connect(vs[0].Addr(), vs[1].Addr()); err != nil {
		t.Fatalf("connecting the bare seat: %v", err)
	}

	// Long enough for several catch-up attempts to fail, short enough not to
	// hide behind a slow runner: the failure is immediate and permanent,
	// because block 1 no longer exists anywhere.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if bare.Height() > 0 {
			t.Fatalf("a wiped seat without a checkpoint reached height %d: the drill's recovery is not the checkpoint", bare.Height())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if h := bare.Height(); h != 0 {
		t.Fatalf("bare seat height = %d, want 0", h)
	}
	// And the stuck node must SAY SO. Before this, the only line about the
	// dead end was printed by the peer that refused; the node an operator is
	// looking at stayed silent while it failed to vote.
	if !bare.PullRefusedByPrune() {
		t.Fatalf("the bare seat never diagnosed its own dead end: its log says nothing about sitting below a peer's pruning horizon")
	}
}
