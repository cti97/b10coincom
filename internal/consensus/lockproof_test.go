package consensus

// The F-3 wedge, and the fix, at engine level.
//
// THE DEFECT (audit-2026-11-30, F-3). A seat that was the ONLY one locked at a
// stalled height comes back from a restart holding a promise and nothing else:
// locks.log records (height, round, blockID), so the restarted engine knows
// what it promised but has neither the block's bytes nor the prevotes that
// justified them. It therefore cannot re-propose, prevotes nil on every other
// block, and with a quorum equal to the whole committee no other polka can
// form without it. The audit reproduced that at engine level: no commit in
// 300-900 rounds across three further restarts.
//
// THE FIX. The engine hands the evidence to the store the moment a lock moves
// (persistLockProof), and a restarted engine takes it back (restoreLockProof).
// These tests pin both halves: the hook carries the real block and the real
// polka, and an engine restored from what the hook wrote re-proposes that
// block instead of building a fresh one.

import (
	"testing"

	"github.com/cti97/b10coincom/internal/crypto"
	"github.com/cti97/b10coincom/internal/types"
)

// lockWithProof drives a fresh engine to a round-0 lock on blkA, recording what
// the engine hands the store. It mirrors engineLockedAtRound0 but installs the
// proof hook first, which is the whole point: what a restart has to work with
// is exactly what this hook wrote.
func lockWithProof(t *testing.T, cfg Config, idx int, height uint64, parent [32]byte, blkA types.Block) (fired int, block, justification []byte, validRound int64) {
	t.Helper()
	e := NewEngine(cfg, height, parent, testCommitteeKey(idx), func(h uint64, r uint32, p [32]byte) (types.Block, error) {
		return testProposer(t, cfg, h, r, p), nil
	})
	e.SetValidate(func(*types.Block) error { return nil })
	e.persistLockProof = func(_ uint64, _ uint32, _ [32]byte, vr int64, b, j []byte) {
		fired++
		validRound, block, justification = vr, b, j
	}
	p := &Proposal{Height: height, Round: 0, Block: blkA, ValidRound: -1, Validator: cfg.Proposer(height, 0, parent)}
	p.Sig = signProposal(t, cfg, p)
	if err := e.OnMessage(EncodeProposal(p)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(cfg.Committee) && !e.Locked(); i++ {
		if i == idx {
			continue
		}
		if err := e.OnMessage(EncodeVote(voteFrom(t, cfg, i, MsgPrevote, height, 0, blkA.ID()))); err != nil {
			t.Fatal(err)
		}
	}
	if !e.Locked() {
		t.Fatal("fixture: the engine did not lock on the polka")
	}
	return fired, block, justification, validRound
}

// The hook must fire once, with the locked block's own bytes and a polka that
// re-tallies to a quorum - not with an empty placeholder a restart could not
// use.
func TestLockingPersistsTheBlockAndItsPolka(t *testing.T) {
	cfg := evenCommittee(t, 4, 1)
	parent := crypto.HashParts([]byte("parent"))
	idx := 1
	h := roundProposerHeight(t, cfg, idx, 1, parent)
	blkA := testProposer(t, cfg, h, 0, parent)

	fired, block, justification, validRound := lockWithProof(t, cfg, idx, h, parent, blkA)
	if fired != 1 {
		t.Fatalf("persistLockProof fired %d times for one lock, want exactly 1", fired)
	}
	if validRound != 0 {
		t.Fatalf("the proof claims ValidRound %d; the polka formed at round 0", validRound)
	}
	decoded, err := types.DecodeBlock(block)
	if err != nil {
		t.Fatalf("the persisted block does not decode: %v", err)
	}
	decodedID, lockedID := decoded.ID(), blkA.ID()
	if decodedID != lockedID {
		t.Fatalf("the persisted block is %x, not the locked %x", decodedID[:8], lockedID[:8])
	}
	votes, err := decodeVoteList(justification)
	if err != nil {
		t.Fatalf("the persisted justification does not decode: %v", err)
	}
	vs := NewVoteSet(cfg, h, 0, MsgPrevote)
	for _, v := range votes {
		if _, err := vs.Add(v); err != nil {
			t.Fatalf("the persisted polka holds a vote the set refuses: %v", err)
		}
	}
	if _, ok := vs.AnyQuorum(); !ok {
		t.Fatalf("the persisted polka is %d votes but not a quorum: a restart could not justify a re-proposal with it", len(votes))
	}
}

// The decisive one: a restarted seat, holding only what the store kept, must
// re-propose the locked block. Without the proof it builds a fresh block -
// which its own lock then refuses - and that is the wedge.
func TestARestartedSeatReProposesTheBlockItLocked(t *testing.T) {
	cfg := evenCommittee(t, 4, 1)
	parent := crypto.HashParts([]byte("parent"))
	idx := 1
	h := roundProposerHeight(t, cfg, idx, 1, parent)
	blkA := testProposer(t, cfg, h, 0, parent)

	_, blockBytes, justification, validRound := lockWithProof(t, cfg, idx, h, parent, blkA)
	blk, err := types.DecodeBlock(blockBytes)
	if err != nil {
		t.Fatal(err)
	}
	votes, err := decodeVoteList(justification)
	if err != nil {
		t.Fatal(err)
	}

	// The restarted engine: same seat, same height, same parent - and nothing
	// in memory but what a restart would rebuild.
	built := false
	e := NewEngine(cfg, h, parent, testCommitteeKey(idx), func(hh uint64, r uint32, p [32]byte) (types.Block, error) {
		built = true
		return testProposer(t, cfg, hh, r, p), nil
	})
	e.SetValidate(func(*types.Block) error { return nil })
	e.restoreLock(0, blkA.ID())
	e.restoreLockProof(blk, votes, validRound)

	e.enterRound(1)
	if err := e.StartProposing(); err != nil {
		t.Fatalf("the restored seat could not propose: %v", err)
	}
	if built {
		t.Fatal("the restored seat built a FRESH block: with its lock that block is refused, and the height never commits (F-3)")
	}
	var prop *Proposal
	for _, o := range e.Drain() {
		if p := tryProposal(o.Data); p != nil {
			prop = p
		}
	}
	if prop == nil {
		t.Fatal("no proposal was emitted")
	}
	gotID, lockedA := prop.Block.ID(), blkA.ID()
	if gotID != lockedA {
		t.Fatalf("the restored seat proposed %x; it is locked on %x", gotID[:8], lockedA[:8])
	}
	if prop.ValidRound != validRound {
		t.Fatalf("the re-proposal claims ValidRound %d, the proof was formed at %d", prop.ValidRound, validRound)
	}
	if len(prop.Justification) == 0 {
		t.Fatal("the re-proposal carries no justification: a peer would refuse it, and the lock would still bind")
	}

	// The control: the same engine WITHOUT the proof is the wedge - it builds
	// a fresh block its own lock will refuse. Pinning it here keeps the test
	// honest about what the proof buys.
	eNoProof := NewEngine(cfg, h, parent, testCommitteeKey(idx), func(hh uint64, r uint32, p [32]byte) (types.Block, error) {
		return testProposer(t, cfg, hh, r, p), nil
	})
	eNoProof.SetValidate(func(*types.Block) error { return nil })
	eNoProof.restoreLock(0, blkA.ID())
	eNoProof.enterRound(1)
	if err := eNoProof.StartProposing(); err != nil {
		t.Fatalf("without the proof the seat must still propose (and be refused), got: %v", err)
	}
	var fresh *Proposal
	for _, o := range eNoProof.Drain() {
		if p := tryProposal(o.Data); p != nil {
			fresh = p
		}
	}
	if fresh == nil {
		t.Fatal("without the proof the seat emitted no proposal at all")
	}
	if fresh.Block.ID() == blkA.ID() {
		t.Fatal("without the proof the seat reproduced the locked block byte for byte: the control proves nothing on this fixture")
	}
}

// restoreLockProof must refuse evidence for a block its lock does not name:
// re-proposing under the wrong promise is the one direction this path must
// never take.
func TestRestoreLockProofRefusesEvidenceForAnotherBlock(t *testing.T) {
	cfg := evenCommittee(t, 4, 1)
	parent := crypto.HashParts([]byte("parent"))
	idx := 1
	h := roundProposerHeight(t, cfg, idx, 1, parent)
	blkA := testProposer(t, cfg, h, 0, parent)
	other := testProposer(t, cfg, h, 0, crypto.HashParts([]byte("other-parent")))

	e := newTestEngine(t, cfg, idx, h, parent)
	e.restoreLock(0, blkA.ID())
	e.restoreLockProof(&other, []*Vote{voteFrom(t, cfg, 0, MsgPrevote, h, 0, other.ID())}, 0)
	if e.lockedBlock != nil {
		t.Fatal("the engine adopted evidence for a block its lock does not name")
	}
}
