package devnet

// The WIRE proof, brief Task 6 Step 1. The simulator proves the PROTOCOL; this
// proves the WIRE: four validators, four real TCP connections on 127.0.0.1, one
// process — the same consensus code (Driver over Engine), the same catch-up
// (Syncer) and the same node-layer wiring the CLI's --peers path runs on the
// Pis, over sockets instead of a virtual network.
//
// What each test names, and the one thing that must break for it to fail (the
// mutants are compiled, placed, run and reported in task-6-report.md):
//
//   - TestFourValidatorsFinaliseOverRealTCP — consensus frames must reach the
//     engine over sockets. The vote/wire tag collision (both namespaces use
//     1/2/3) means a router that routes by a bare tag comparison, or that
//     never hands consensus frames to the driver at all, starves the engine
//     and the run never reaches the target.
//   - TestAValidatorThatJoinsLateCatchesUpOverTCP — the HELLO-driven
//     catch-up wave plus the post-adoption driver rebuild. A late joiner
//     stands at height 0 against peers at height >= 6; no peer's engine will
//     vote at its height 1 (messages carry heights, and the peers have moved
//     on), so the ONLY path up is an adopted, certificate-gated pull —
//     without catch-up, or without the rebuild that re-arms the engine at the
//     adopted head, the joiner parks forever.
//   - TestFourValidatorsFinaliseThroughTheRelayStar — the relay integration:
//     validators dial OUT to one dumb forwarder (the topology the Pi run will
//     actually use). A runtime or CLI mutant that drops the relay dial leaves
//     an empty peer set and heights frozen at 0.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cti97/b10coincom/internal/relay"
)

// startListening starts one networked validator listening on its own loopback
// port, dialing nothing: the caller collects the whole committee's addresses
// first, then connectMesh joins them in a full mesh.
func startListening(t *testing.T, index, total int) *Validator {
	t.Helper()
	v, err := StartValidator(ValidatorConfig{
		Dir:        t.TempDir(),
		Index:      index,
		Validators: total,
		Listen:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("starting validator %d: %v", index, err)
	}
	return v
}

// connectMesh dials every other validator's listener from every validator.
// The transports' own cross-dial duplicate resolution (the identical rank at
// both ends) is what leaves exactly one healthy link per pair.
func connectMesh(vs []*Validator) error {
	for i, v := range vs {
		var addrs []string
		for j, w := range vs {
			if i != j {
				addrs = append(addrs, w.Addr())
			}
		}
		if err := v.Connect(addrs...); err != nil {
			return err
		}
	}
	return nil
}

// closeAll tears every validator down; it tolerates nil slots so a deferred
// call is safe while one is still being started.
func closeAll(vs []*Validator) {
	for _, v := range vs {
		if v != nil {
			_ = v.Close()
		}
	}
}

func heightsOf(vs []*Validator) []uint64 {
	out := make([]uint64, len(vs))
	for i, v := range vs {
		out[i] = v.Height()
	}
	return out
}

func minMax(hs []uint64) (min, max uint64) {
	min, max = hs[0], hs[0]
	for _, h := range hs[1:] {
		if h < min {
			min = h
		}
		if h > max {
			max = h
		}
	}
	return min, max
}

// stallReport names, per validator, WHY a networked run is not advancing. The
// committed height alone cannot: a node with a refused Append (parked) and a
// node whose round ladder has run past the committee's (undecidable) report the
// same frozen height, and the CI failure this exists for - a 3-of-4 committee
// sitting at height 1 for a full minute under `go test -race` - could not be
// told apart from a merely slow run in the log it left behind. It reads only
// exported, lock-guarded observables; nil slots are the validators a deferred
// closeAll tolerates.
//
// THE SECOND HALF, added after that report still could not answer the question
// it was written for. A stalled run at `heights [0 0 0]`, round 108, parked
// false, syncdropped 0, adopted 0, peers 2 is consistent with four different
// faults, and the first report named none of them:
//
//  1. FRAMES LOST IN DELIVERY - `frames=` counts verified consensus frames the
//     node handed to its driver, and `router[refused/dup/unknown]` plus
//     `drops[otherheight/early/late/...]` say where they went if they arrived.
//     Zero frames against live peers is delivery; nonzero frames with empty
//     tallies is judging.
//  2. VOTES SHORT OF QUORUM - each round prints `prevote votes= power= quorum=`
//     and the per-block-ID split, so "three live seats split two ways" is
//     visible without a rerun.
//  3. PROPOSALS ABSENT OR NIL-PREVOTED - each round prints `proposal=absent`
//     or the block it accepted, `selfprevote=nil` (or the block this engine
//     voted for), and its `step`.
//  4. THE PROPOSER DRAW - each round names the drawn committee seat and marks
//     it `(self)` or `(absent)`, so "the absent seat proposed everything" is
//     checkable at a glance rather than re-derived by hand.
//
// The round history is a bounded ring (the driver's last diagRingRounds
// entries), printed newest first; it never grows with the length of a run.
func stallReport(vs []*Validator) string {
	var b strings.Builder
	b.WriteString("\n\tper validator [height round parked syncdropped adopted peers]:")
	live := make(map[int]bool, len(vs))
	for _, v := range vs {
		if v != nil {
			live[v.Seat()] = true
		}
	}
	for i, v := range vs {
		if v == nil {
			fmt.Fprintf(&b, "\n\t%d: not started", i)
			continue
		}
		d := v.DiagCounters()
		fmt.Fprintf(&b, "\n\t%d: [%d %d %v %d %d %d] seat=%d step=%s frames=%d quorum=%d/%d drops[otherheight=%d early=%d late=%d foreignprop=%d wrongprop=%d dupprop=%d dupvote=%d] router[refused=%d dup=%d unknown=%d]",
			i, v.Height(), v.Round(), v.AppendRefused(),
			v.SyncRequestsDropped(), v.BlocksAdopted(), v.PeerCount(),
			v.Seat(), v.Step(), v.FramesIn(), v.Quorum(), v.TotalPower(),
			d.OtherHeightVotes, d.EarlyVotes, d.LateVotes,
			d.ForeignProposals, d.WrongProposerProposals,
			d.DuplicateProposals, d.DuplicateVotes,
			v.RefusedBeforeVerify(), v.DuplicatesDropped(), v.UnknownDropped())
		rounds := v.DiagRounds()
		if len(rounds) == 0 {
			b.WriteString("\n\t  (no round observed yet)")
			continue
		}
		quorum := v.Quorum()
		for j := len(rounds) - 1; j >= 0; j-- {
			r := rounds[j]
			who := fmt.Sprintf("seat%d", r.Proposer)
			switch {
			case r.Proposer == v.Seat():
				who += "(self)"
			case !live[r.Proposer]:
				who += "(absent)"
			}
			prop := "absent"
			if r.HasProposal {
				prop = fmt.Sprintf("block=%x", r.ProposalID[:4])
			}
			self := "none"
			switch {
			case r.Prevote.OwnCast && r.Prevote.OwnID == ([32]byte{}):
				self = "nil"
			case r.Prevote.OwnCast:
				self = fmt.Sprintf("block=%x", r.Prevote.OwnID[:4])
			}
			fmt.Fprintf(&b, "\n\t  r%d h%d proposer=%s proposal=%s %s %s selfprevote=%s step=%s",
				r.Round, r.Height, who, prop,
				stallTally("prevote", r.Prevote, quorum),
				stallTally("precommit", r.Precommit, quorum),
				self, r.Step)
		}
	}
	return b.String()
}

// reachError is what waitAllReach reports when the height was never reached.
// It is a function, not an inline Fatalf, so the test below can assert the
// message names the mechanism WITHOUT waiting out a real stall.
func reachError(vs []*Validator, target uint64, timeout time.Duration) error {
	return fmt.Errorf("validators did not reach height %d in %s; heights %v%s",
		target, timeout, heightsOf(vs), stallReport(vs))
}

// convergedError is waitConvergedEqual's half of the same report.
func convergedError(vs []*Validator, target uint64, timeout time.Duration) error {
	return fmt.Errorf("the committee did not converge to a common height >= %d in %s; heights %v%s",
		target, timeout, heightsOf(vs), stallReport(vs))
}

// waitAllReach polls until every validator named by the slice stands at or
// above target.
func waitAllReach(t *testing.T, vs []*Validator, target uint64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		hs := heightsOf(vs)
		if min, _ := minMax(hs); min >= target {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(reachError(vs, target, timeout))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// reachAllowance is how long a wait tolerates NO height advance: the product's
// own stall window (stallFor) plus one block interval for every block still
// missing at the cadence this run has measured. It is a function so the SHAPE
// is what a test pins, not a number: the allowance grows with the work still
// to do and with the rate actually observed, and is never below the stall
// window.
func reachAllowance(remaining uint64, perBlock, stallFor time.Duration) time.Duration {
	return stallFor + time.Duration(remaining)*perBlock
}

// reachByWork waits until every validator stands at or above target, with a
// deadline DERIVED from the work still missing rather than fixed in seconds
// (testrun 2026-11-06, T-1).
//
// The rotation fixtures commit about one block per driver tick (`cadence`), so
// a wait that still needs `target-min` blocks is given `stallFor` - the window
// after which the NODE ITSELF calls the height stalled (stallReportAfter) -
// plus one measured block interval per block still missing. The interval is
// MEASURED from this run: wall time per block since the wait began, re-read on
// every advance. A host running 100x slower than an idle one therefore gets
// ~100x the allowance for the blocks it still needs, instead of the same 60 s
// that used to time out at height 0 while the chain was merely starved.
//
// It cannot mask a hang: the allowance is re-armed ONLY by a height advance,
// and a chain that stops advancing is reported after `stallFor` naming the
// heights it saw. Nothing extends the window while nothing is produced.
func reachByWork(vs []*Validator, target uint64, cadence, stallFor time.Duration) error {
	start := time.Now()
	min0, _ := minMax(heightsOf(vs))
	if min0 >= target {
		return nil
	}
	if cadence <= 0 {
		cadence = time.Millisecond
	}
	last, lastAt := min0, start
	perBlock := cadence
	for {
		min, _ := minMax(heightsOf(vs))
		if min >= target {
			return nil
		}
		now := time.Now()
		if min > last {
			last, lastAt = min, now
			if produced := last - min0; produced > 0 {
				if measured := now.Sub(start) / time.Duration(produced); measured > perBlock {
					perBlock = measured
				}
			}
		}
		if waited := now.Sub(lastAt); waited > reachAllowance(target-last, perBlock, stallFor) {
			return fmt.Errorf("no height advanced for %s (heights %v, target %d, measured %s per block): the fixture is not making progress, so this is a stall and not a slow run\n  %s",
				waited, heightsOf(vs), target, perBlock, stallSnapshot(vs))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// waitReachByWork is reachByWork with the product's own stall window, for the
// liveness waits in the rotation fixtures.
func waitReachByWork(t *testing.T, vs []*Validator, target uint64, cadence time.Duration) {
	t.Helper()
	if err := reachByWork(vs, target, cadence, stallReportAfter); err != nil {
		t.Fatal(err)
	}
}

// workWait is the deadline for a derived observable that needs at most
// `blocks` more committed blocks: the product's stall window plus one block
// interval per block, using the driver's own round floor
// (stallReportRounds, "eight rounds at one height") as the per-block
// multiplier. Same shape as reachAllowance - derived from what the observable
// needs, not chosen.
func workWait(blocks uint64, cadence time.Duration) time.Duration {
	return reachAllowance(blocks*stallReportRounds, cadence, stallReportAfter)
}

// waitConvergedEqual polls until every validator stands at ONE height H with
// H >= target, and returns H. EQUALITY — not merely "all at or past target" —
// is the convergence claim: a validator that fell behind must have adopted
// the blocks it missed, because catch-up is the only way a shorter history
// meets a longer one at the same height on a live network.
func waitConvergedEqual(t *testing.T, vs []*Validator, target uint64, timeout time.Duration) uint64 {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		hs := heightsOf(vs)
		if min, max := minMax(hs); min == max && min >= target {
			return min
		}
		if time.Now().After(deadline) {
			t.Fatal(convergedError(vs, target, timeout))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// waitAdopted polls until the validator has adopted at least want blocks.
// The counter trails its own chain by microseconds — the wave's add runs
// when the whole pull returns, and a height the chain already holds is
// visible within that same tick — so this is bounded patience over an
// eventually-consistent pair, not a sleep-and-hope.
func waitAdopted(t *testing.T, v *Validator, want uint64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if got := v.BlocksAdopted(); got >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("validator adopted only %d blocks within %s (want >= %d); catch-up did not carry it up", v.BlocksAdopted(), timeout, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// assertVotesAtOrAbove polls until the validator's own outgoing votes include
// one at or above `height`: the returning member's weight is back in the
// consensus at the committee's current height, not a passenger learning by
// pull while its stale engine votes at a long-past height.
func assertVotesAtOrAbove(t *testing.T, v *Validator, height uint64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, vh := range v.VotedHeights() {
			if vh >= height {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no outgoing vote at or above height %d within %s: the returning member's vote-weight is not back in the tally", height, timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// assertIdenticalHistory requires every validator to hold the identical block
// at every height 0..through: the per-height agreement walk, over real
// sockets. A fork at ANY committed height — the safety property — fails here
// by name.
func assertIdenticalHistory(t *testing.T, vs []*Validator, through uint64) {
	t.Helper()
	for h := uint64(0); h <= through; h++ {
		ref, err := vs[0].Chain().BlockAt(h)
		if err != nil {
			t.Fatalf("reading validator 0 at height %d: %v", h, err)
		}
		for i, v := range vs[1:] {
			b, err := v.Chain().BlockAt(h)
			if err != nil {
				t.Fatalf("reading validator %d at height %d: %v", i+1, h, err)
			}
			if b.ID() != ref.ID() {
				id1, id2 := ref.ID(), b.ID()
				t.Fatalf("SAFETY VIOLATION: validators 0 and %d hold conflicting blocks at height %d: %x vs %x",
					i+1, h, id1[:8], id2[:8])
			}
		}
	}
}

// The brief's flagship: four validators, four real TCP connections (a full
// mesh of 127.0.0.1:0 listeners and dials), one process, finalising 20 blocks
// and agreeing on every one of them.
func TestFourValidatorsFinaliseOverRealTCP(t *testing.T) {
	vs := make([]*Validator, 4)
	for i := range vs {
		vs[i] = startListening(t, i, 4)
	}
	defer closeAll(vs)
	if err := connectMesh(vs); err != nil {
		t.Fatal(err)
	}

	h := waitConvergedEqual(t, vs, 20, 90*time.Second)
	assertIdenticalHistory(t, vs, h)
}

// A validator that misses blocks catches up and converges — M3's deferred
// scenario 1, now over sockets. Three validators mesh and commit; the fourth
// joins AFTER with an empty chain. Its engine's height-1 rounds can never
// reach quorum against peers already at 6+, so convergence proves the
// catch-up path (HELLO heights -> pull -> certificate-gated adoption ->
// driver rebuild), not the round protocol.
func TestAValidatorThatJoinsLateCatchesUpOverTCP(t *testing.T) {
	vs := make([]*Validator, 4)
	for i := 0; i < 3; i++ {
		vs[i] = startListening(t, i, 4)
	}
	defer closeAll(vs)
	if err := connectMesh(vs[:3]); err != nil {
		t.Fatal(err)
	}
	// This budget reflects what the protocol ACTUALLY guarantees, which is not
	// a 60-second margin. If one of the three live seats falls a round or two
	// ahead - the `-race` clock/dispatch skew that produced this test's CI
	// flake - the round gap closes only through the timeout-ladder asymmetry,
	// and its latency grows with BOTH the gap and the round it starts at. At
	// this devnet's production timeouts (base 200ms, step 100ms) the estimate
	// near the old cap's round 16 is gap 1 ~2s, gap 3 ~150s and the
	// constructed gap-5 shape ~8.2 min, which this ten-minute budget clears.
	// The same five-round gap STARTING AT ROUND 40 was measured at 1597s
	// (26.6 min) in the constructed three-of-four state - the round the
	// field's rolling-restart stall reached - so ten minutes does NOT bound a
	// recovery from the round a real outage can leave behind, and a deeper
	// divergence (round-40 gap 10 is well over an hour) would exceed it too.
	// The budget below is sized for THIS fixture's near-cap divergence, not
	// offered as a recovery guarantee; removing the old saturating cap turned
	// a permanent park into a finite one - see driver.go's Tick comment and
	// README "Consensus" for the operational consequence.
	waitAllReach(t, vs[:3], 6, 10*time.Minute)

	late, err := StartValidator(ValidatorConfig{
		Dir:        t.TempDir(),
		Index:      3,
		Validators: 4,
		Listen:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	vs[3] = late
	addrs := make([]string, 0, 3)
	for _, v := range vs[:3] {
		addrs = append(addrs, v.Addr())
	}
	if err := late.Connect(addrs...); err != nil {
		t.Fatal(err)
	}

	// The late joiner converges to the SAME height the committee is at.
	h := waitConvergedEqual(t, vs, 8, 120*time.Second)

	// And it got there by ADOPTING the committee's blocks, not by its own
	// consensus, which an empty chain joining a taller committee cannot run:
	// no peer's engine accepts another height, so nobody votes at its height
	// 1. (The counter trails the chain by microseconds - poll it.)
	waitAdopted(t, late, 1, 5*time.Second)

	// And it is a MEMBER again, not a spectator that happened to sync. Two
	// legs name it:
	//   - the whole committee, rebuilt engine included, keeps committing;
	//   - the returning member VOTES AT THE COMMITTEE'S CURRENT HEIGHT again.
	// The second is the leg that pins the rebuild: a rebuild-skip mutant
	// stays a PASSENGER - its chain keeps up through catch-up pulls forever
	// (every wave adopts what it is missing), so heights alone cannot tell
	// the shapes apart, but its vote-weight is permanently out of the tally:
	// its engine still votes only at the height it parked at.
	waitAllReach(t, vs, h+6, 120*time.Second)
	assertIdenticalHistory(t, vs, h+6)
	assertVotesAtOrAbove(t, late, uint64(h), 120*time.Second)
}

// Four validators through the relay star — the topology the Pi run will use.
// Every validator dials OUT to one dumb forwarder and consensus flows over
// the forwarded stream; the fourth joins late through the same relay and
// must catch up over it too, first-response-filed-wins with every answer
// certificate-gated. The dial is ConnectRelay: the connection carries NO ID
// handshake read (audit N-1), so the frames the relay forwards — including
// everything any stranger writes to it — can neither name nor sever the
// links; consensus frames arrive under the one fixed relay connection name.
func TestFourValidatorsFinaliseThroughTheRelayStar(t *testing.T) {
	rl := relay.New(relay.Options{})
	defer rl.Close()
	if err := rl.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	raddr := rl.Addr().String()

	vs := make([]*Validator, 4)
	for i := 0; i < 3; i++ {
		v, err := StartValidator(ValidatorConfig{Dir: t.TempDir(), Index: i, Validators: 4})
		if err != nil {
			t.Fatal(err)
		}
		vs[i] = v
		if err := v.ConnectRelay(raddr); err != nil {
			t.Fatal(err)
		}
	}
	defer closeAll(vs)
	waitAllReach(t, vs[:3], 4, 120*time.Second)

	late, err := StartValidator(ValidatorConfig{Dir: t.TempDir(), Index: 3, Validators: 4})
	if err != nil {
		t.Fatal(err)
	}
	vs[3] = late
	if err := late.ConnectRelay(raddr); err != nil {
		t.Fatal(err)
	}

	h := waitConvergedEqual(t, vs, 6, 150*time.Second)
	// (The counter trails the chain by microseconds - poll it.)
	waitAdopted(t, late, 1, 5*time.Second)
	// And it is a MEMBER again through the same relay: the committee keeps
	// committing and the returned member votes at the current height again
	// (the passenger-shape killer; see the mesh test's note).
	waitAllReach(t, vs, h+6, 150*time.Second)
	assertIdenticalHistory(t, vs, h+6)
	assertVotesAtOrAbove(t, late, uint64(h), 150*time.Second)
}

// TestAStalledRunNamesItsMechanism pins the diagnostic the CI failure needed
// and did not have. The failing run printed one line and a height triple -
// "heights [1 1 1]" - after sixty seconds in the `-race` step, which is exactly
// what a parked node, a node whose round ladder has run past the committee's,
// and a merely starved run all print. The report must name the round and the
// park for every validator, so the next occurrence is diagnosable from the log
// alone rather than by a local rerun that cannot reproduce it.
//
// The mutant this pins: dropping stallReport from reachError/convergedError
// makes this test fail on the missing "round"/"parked"/"syncdropped" fields.
func TestAStalledRunNamesItsMechanism(t *testing.T) {
	v := startListening(t, 0, 4)
	w := startListening(t, 1, 4)
	defer closeAll([]*Validator{v, w})

	for _, tc := range []struct {
		name string
		msg  string
	}{
		{"reach", reachError([]*Validator{v, w}, 6, time.Minute).Error()},
		{"converged", convergedError([]*Validator{v, w}, 6, time.Minute).Error()},
	} {
		// The failure still says what it always said, so no reader loses the
		// headline while gaining the diagnosis.
		if !strings.Contains(tc.msg, "heights [0 0]") {
			t.Fatalf("%s: the message no longer reports the heights it always did: %s", tc.name, tc.msg)
		}
		for _, want := range []string{"round", "parked", "syncdropped", "adopted", "peers"} {
			if !strings.Contains(tc.msg, want) {
				t.Fatalf("%s: the stall message does not name %q, so a stalled run is still mute about its mechanism: %s", tc.name, want, tc.msg)
			}
		}
		// A live, unparked validator reports its real observables: parked false
		// and a round, which is the pair that tells a park apart from a round
		// divergence.
		if !strings.Contains(tc.msg, "\n\t0: [0 ") {
			t.Fatalf("%s: a fresh validator's line is not [height round ...]: %s", tc.name, tc.msg)
		}
		if v.AppendRefused() || w.AppendRefused() {
			t.Fatal("a freshly started validator reports a refused Append")
		}
	}
	// A slot the deferred closeAll tolerates is reported as such, never
	// dereferenced.
	if got := stallReport([]*Validator{v, nil}); !strings.Contains(got, "\n\t1: not started") {
		t.Fatalf("a nil validator slot was not reported as not started: %s", got)
	}
}

// The Close regression pin that used to live here —
// TestValidatorCloseUnderTrafficDoesNotTearTheChain, three rounds of
// committee traffic with one member closing mid-traffic — was replaced by the
// deterministic shutdown-ordering test in tcp_close_order_test.go (Task 9;
// Task 6 review carry-forward): the traffic race needed repeats under -race
// to observe the tear at all, and the gate-removal mutant passed 31 of those
// runs. The deterministic test pins the same production gate without any
// scheduling dependence.

// stallSnapshot is what a liveness failure has to say to be useful: for every
// validator, the height it stands at, the round and step it is judging, the
// power it can reach against the committee's total, how many peers it holds,
// and the promise it is carrying.
//
// The four numbers together name the failure instead of describing the symptom:
//
//   - equal heights, spread-out rounds, no locks     -> a round split (F-2)
//   - equal heights, one lock, the rest without      -> the lock wedge (F-3)
//   - power short of the total on every seat         -> lost peers, not consensus
//   - rounds advancing while heights do not          -> the committee is voting
//     into rounds nobody shares
//   - `refused` climbing                              -> proposals are arriving
//     and being rejected, so the
//     fault is in what is proposed,
//     not in what is missing
//
// The 2026-12-04 production incident cost three days precisely because the
// numbers that would have named it were absent from every report; a test that
// fails with "no progress" and nothing else repeats that mistake at CI speed.
func stallSnapshot(vs []*Validator) string {
	var b strings.Builder
	for i, v := range vs {
		if i > 0 {
			b.WriteString(" | ")
		}
		fmt.Fprintf(&b, "#%d h=%d r=%d step=%s power=%d/%d peers=%d refused=%d",
			i, v.Height(), v.Round(), v.Step(), v.Quorum(), v.TotalPower(), v.PeerCount(), v.RefusedBeforeVerify())
		if st := v.ConsensusStatus(); st != nil && st.Lock != nil {
			fmt.Fprintf(&b, " lock=%d/%d/%s", st.Lock.Height, st.Lock.Round, st.Lock.Block)
		} else {
			b.WriteString(" lock=none")
		}
	}
	return b.String()
}
