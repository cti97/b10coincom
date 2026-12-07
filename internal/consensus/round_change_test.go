package consensus

import (
	"testing"

	"github.com/cti97/b10coincom/internal/chain"
	"github.com/cti97/b10coincom/internal/crypto"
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

// Step 4, in miniature: the 04/12 shape is a seat that is BEHIND, and the
// evidence it used to get was a prevote at a round it had not reached. A
// prevote is tally evidence, not a round instruction, so the seat stayed put -
// that is why the split needed a watchdog restart. An announcement moves it.
func TestAAnnouncementMovesABehindSeatAndAPrevoteDoesNot(t *testing.T) {
	g := genesis.Devnet()
	g.Validators = []genesis.Validator{testValidator(0, 1), testValidator(1, 1), testValidator(2, 1)}
	g.Params.CommitteeSize = 3
	cfg := Config{Committee: g.Validators, TimeoutBase: roundBase, TimeoutStep: roundStep, PowerCapNum: 1, PowerCapDen: 3}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	parent := [32]byte{9}
	const h = uint64(1)
	ahead := newTestEngine(t, cfg, 0, h, parent)
	behind := newTestEngine(t, cfg, 1, h, parent)

	// The ahead seat walks up the ladder the way a live seat does.
	for ahead.Round() < 5 {
		if err := ahead.OnTimeout(TimeoutEvent{Height: h, Round: ahead.Round()}); err != nil {
			t.Fatal(err)
		}
		ahead.Drain()
	}
	if got := ahead.Round(); got != 5 {
		t.Fatalf("the leader is at round %d, want 5", got)
	}

	ann := &Vote{Type: MsgRoundChange, Height: h, Round: 5, Validator: ahead.pub}
	ah := ann.SigningHash()
	ann.Sig = crypto.Sign(ahead.priv, ah[:])
	if err := behind.OnMessage(EncodeVote(ann)); err != nil {
		t.Fatalf("a valid announcement was refused: %v", err)
	}
	if got := behind.Round(); got != 5 {
		t.Fatalf("the behind seat stayed at round %d after a valid announcement for round 5", got)
	}

	// Control: the same seat, one round behind, sees only a PREVOTE at round 5.
	// That is what the pre-Stage-B code had, and it must not move the round.
	behind2 := newTestEngine(t, cfg, 2, h, parent)
	pv := &Vote{Type: MsgPrevote, Height: h, Round: 5, Validator: ahead.pub}
	ph := pv.SigningHash()
	pv.Sig = crypto.Sign(ahead.priv, ph[:])
	if err := behind2.OnMessage(EncodeVote(pv)); err != nil {
		t.Fatalf("a valid prevote was refused: %v", err)
	}
	if got := behind2.Round(); got != 0 {
		t.Fatalf("a prevote at round 5 moved a seat at round 0 to %d: tally evidence is not a round instruction", got)
	}
}

// The claim Stage B exists to make, in the smallest honest form: three seats
// split across rounds 0, 3 and 7 converge on the HIGHEST announced round, and
// they do it from one announcement each - not by walking the ladder until the
// numbers coincide. This is the 04/12 shape: nothing locked, every seat alive,
// rounds diverged.
func TestASplitHealsOnTheHighestAnnouncementInOneExchange(t *testing.T) {
	g := genesis.Devnet()
	vals := []genesis.Validator{testValidator(0, 1), testValidator(1, 1), testValidator(2, 1)}
	g.Validators = vals
	g.Params.CommitteeSize = 3
	cfg := Config{Committee: vals, TimeoutBase: roundBase, TimeoutStep: roundStep, PowerCapNum: 1, PowerCapDen: 3}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	parent := [32]byte{7}
	const h = uint64(1)
	engines := []*Engine{
		newTestEngine(t, cfg, 0, h, parent),
		newTestEngine(t, cfg, 1, h, parent),
		newTestEngine(t, cfg, 2, h, parent),
	}
	// The highest seat's LAST announcement is the one a peer needs: it names
	// the round the seat is in now.
	var last *Vote
	for i, target := range []uint32{0, 3, 7} {
		for engines[i].Round() < target {
			if err := engines[i].OnTimeout(TimeoutEvent{Height: h, Round: engines[i].Round()}); err != nil {
				t.Fatal(err)
			}
			for _, o := range engines[i].Drain() {
				if v, err := DecodeVote(o.Data); err == nil && v.Type == MsgRoundChange && i == 2 {
					last = v
				}
			}
		}
	}
	if last == nil || last.Round != 7 {
		t.Fatalf("the highest seat announced %+v, want a round-change for round 7", last)
	}
	for _, e := range engines[:2] {
		if err := e.OnMessage(EncodeVote(last)); err != nil {
			t.Fatalf("a valid announcement was refused: %v", err)
		}
		if e.Round() != 7 {
			t.Fatalf("a seat that heard round 7 is at round %d", e.Round())
		}
	}
}

// The counter is the structural evidence Stage B works, so it must be exactly
// right: a timeout moves a seat one round and is NOT following; a valid
// announcement moves it to the announced round and IS. A test that sampled
// rounds over the wire could not tell these apart when a round lived for less
// than the sampling period - this can, because the engine counts the event.
func TestATimeoutAddsNothingToTheFollowCounterAndAnAnnouncementAddsOne(t *testing.T) {
	g := genesis.Devnet()
	vals := []genesis.Validator{testValidator(0, 1), testValidator(1, 1), testValidator(2, 1)}
	g.Validators = vals
	g.Params.CommitteeSize = 3
	cfg := Config{Committee: vals, TimeoutBase: roundBase, TimeoutStep: roundStep, PowerCapNum: 1, PowerCapDen: 3}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	parent := [32]byte{3}
	const h = uint64(1)
	ahead := newTestEngine(t, cfg, 0, h, parent)
	behind := newTestEngine(t, cfg, 1, h, parent)

	// Timeouts: one round each, and the counter must not move.
	if err := behind.OnTimeout(TimeoutEvent{Height: h, Round: behind.Round()}); err != nil {
		t.Fatal(err)
	}
	behind.Drain()
	if got := behind.AnnouncementsFollowed(); got != 0 {
		t.Fatalf("a timeout added %d to the follow counter: a timeout is walking, not following", got)
	}
	if got := behind.Round(); got != 1 {
		t.Fatalf("the timeout left the seat at round %d, want 1", got)
	}

	// One announcement, and the counter must move by exactly one.
	ann := &Vote{Type: MsgRoundChange, Height: h, Round: 6, Validator: ahead.pub}
	ah := ann.SigningHash()
	ann.Sig = crypto.Sign(ahead.priv, ah[:])
	if err := behind.OnMessage(EncodeVote(ann)); err != nil {
		t.Fatal(err)
	}
	if got := behind.AnnouncementsFollowed(); got != 1 {
		t.Fatalf("following an announcement counted %d, want 1", got)
	}
	if got := behind.Round(); got != 6 {
		t.Fatalf("the seat is at round %d after following an announcement for 6", got)
	}
}

// The stride bound at the magnitudes the report cares about. The table test
// above pins the boundary at small rounds; the report's scenario speaks of
// rounds 30, 100 and 400, and the bound must mean the same thing there. With
// unsigned arithmetic the wrapped case is the one that could go wrong: a
// backward announcement must not look "far ahead" because the subtraction
// underflowed into a small number.
func TestTheStrideBoundMeansTheSameThingAtRoundFourHundred(t *testing.T) {
	cases := []struct {
		local, announced uint32
		want             uint32
		ok               bool
		why              string
	}{
		{300, 316, maxRoundEscalation + 300, true, "exactly the stride ahead: followed"},
		{300, 317, 0, false, "one past the stride: inert, however many rounds the committee has run"},
		{400, 384, 0, false, "16 behind: never backwards"},
		{400, 0, 0, false, "a wrapped or reset announcement at round 400 is not 400 ahead"},
		{30, 46, 46, true, "the smallest round the scenario names follows the same rule"},
	}
	for _, c := range cases {
		got, ok := roundChangeTarget(c.local, c.announced)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("roundChangeTarget(%d, %d) = (%d, %v), want (%d, %v): %s", c.local, c.announced, got, ok, c.want, c.ok, c.why)
		}
	}
}
