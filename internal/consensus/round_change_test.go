package consensus

import (
	"testing"

	"github.com/cti97/b10coincom/internal/chain"
	"github.com/cti97/b10coincom/internal/genesis"
)

// The bound Stage B's safety rests on: an announcement moves the round only
// when it is strictly ahead and within the local jump stride. Every other
// announcement is inert - including the one that would park the committee at a
// round it could never reach by counting timeouts.
func TestRoundChangeTargetIsBoundedAheadAndNeverBackwards(t *testing.T) {
	cases := []struct {
		local, announced uint32
		want             uint32
		ok               bool
		why              string
	}{
		{0, 0, 0, false, "the round it is already in"},
		{5, 4, 0, false, "backwards: a seat never un-moves"},
		{5, 6, 6, true, "one ahead, the ordinary split"},
		{5, 5 + maxRoundEscalation, 5 + maxRoundEscalation, true, "exactly the stride"},
		{5, 5 + maxRoundEscalation + 1, 0, false, "one past the stride"},
		{5, 1 << 31, 0, false, "an absurd round must not park the engine"},
		{5, 0, 0, false, "round zero is never a target"},
		{1 << 31, 3, 0, false, "a wrapped round fails the bound instead of passing it"},
	}
	for _, c := range cases {
		got, ok := roundChangeTarget(c.local, c.announced)
		if ok != c.ok || got != c.want {
			t.Fatalf("roundChangeTarget(%d, %d) = (%d, %v), want (%d, %v) - %s",
				c.local, c.announced, got, ok, c.want, c.ok, c.why)
		}
	}
}

// Step 3: the seat that times out ANNOUNCES the round it has entered, and the
// announcement follows the entry (its Round is the new one, not the old one).
// This is the half a split needs: the peer that is behind hears it and follows.
func TestATimedOutSeatAnnouncesTheRoundItHasEntered(t *testing.T) {
	g := genesis.Devnet()
	// TWO seats, one of them absent: with quorum = whole committee the lone
	// live seat cannot commit on its own, so its round runs out - which is the
	// timeout this test is about.
	g.Validators = []genesis.Validator{testValidator(0, 1), testValidator(1, 1)}
	g.Params.CommitteeSize = 2
	cfg := Config{Committee: g.Validators, TimeoutBase: roundBase, TimeoutStep: roundStep, PowerCapNum: 1, PowerCapDen: 2}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ch, err := chain.Open(g, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	rec := &recordingTransport{Transport: silentInner{}}
	d := mustDriver(t, cfg, ch, testCommitteeKey(0), rec, nil)

	d.Tick(0)         // arm the round-0 deadline
	d.Tick(roundBase) // fire it: the engine enters round 1 and announces it

	var announced []*Vote
	_, votes := countWire(t, rec)
	for _, v := range votes {
		if v.Type == MsgRoundChange {
			announced = append(announced, v)
		}
	}
	if len(announced) == 0 {
		t.Fatalf("a timed-out seat announced nothing: of %d votes emitted, none was a round change", len(votes))
	}
	last := announced[len(announced)-1]
	if last.Round != 1 {
		t.Fatalf("the announcement names round %d, want the entered round 1", last.Round)
	}
	if err := last.Verify(); err != nil {
		t.Fatalf("the announcement does not verify: %v", err)
	}
	if got := d.Round(); got != 1 {
		t.Fatalf("the seat is at round %d after its timeout, want 1", got)
	}
}
