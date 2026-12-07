package devnet

// tcpnode.go is the networked validator of M4 Task 6: one process running the
// real consensus stack over a real transport. The CLI's `--peers`/`--relay`
// path and the in-process TCP integration test drive exactly this code, which
// is the point of the boundary the M3/M4 milestones kept: the engine's round
// protocol, the quorum rule and the certificate gate are untouched - the
// NETWORK is.
//
// Structure of one validator:
//
//   - a tcp.TcpTransport (the shipped socket transport), its listener optional
//     and its dial list given by the caller (the CLI joins --peers and
//     --relay, dialling peers directly and the relay through ConnectRelay:
//     a relay connection must NOT run the ID handshake - the relay forwards
//     everyone's frames, so "the first frame" is stranger-selectable, which
//     is exactly the N-1 defect);
//   - a consensus.Syncer over that transport, doing both catch-up halves:
//     ANSWERING (the router feeds it BLOCK_SYNC requests, it serves certified
//     heights) and PULLING (the wave loop pulls from the tallest peer);
//   - a consensus.MessageRouter splitting consensus frames from wire frames.
//     The two message unions once shared the numeric range 1-3; audit N-5
//     renumbered the wire tags to a disjoint range (wire.WireTagFloor), and
//     routing still goes by VERIFIED decode, never by a bare tag comparison
//     (see the router's doc);
//   - a consensus.Driver whose OnMessage the router hands consensus frames
//     to, and whose commit witness archives every commit's certificate
//     (Design Decision 8) so the chain this node holds is pullable by a peer;
//   - the loops: the tick loop (the driver's clock at TickEvery), the wave
//     loop (HELLO heights out, catch-up pull in), and the bounded pool of
//     BLOCK_SYNC workers the router hands requests to (audit C-4), so serving
//     a request never runs on the transport's dispatch goroutine.
//
// Two concurrency rules keep the engine's single-threaded model intact over
// sockets, which the in-process simulator never had to care about:
//
//   - ONE mutex (mu) serialises every driver operation - the tick loop's
//     Tick and the reader goroutines' message dispatch through route. The
//     socket transport may deliver from many readers; the engine must never
//     be re-entered mid-step, or state transitions depend on goroutine
//     scheduling rather than message order. The sync workers are outside
//     this rule by construction: they read the chain and the syncer archive
//     and never touch the engine.
//   - The pull NEVER holds mu. It touches only the chain (whose own lock
//     serialises Append against the driver's) and the syncer (whose one
//     in-flight request is the pull's). The interleavings a commit and an
//     adoption can form are all safe - a collision at one height fails the
//     loser's Append against the chain, which is the gate, not a bug - with
//     ONE consequence handled explicitly: after a pull adopts anything, the
//     driver is REBUILT (rebuildDriver), because its engine still judges a
//     height the chain has already decided. A stale engine keeps round-looping
//     forever at a height nobody is at; the rebuild is the rejoin.

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cti97/b10coincom/internal/chain"
	"github.com/cti97/b10coincom/internal/consensus"
	"github.com/cti97/b10coincom/internal/crypto"
	"github.com/cti97/b10coincom/internal/genesis"
	"github.com/cti97/b10coincom/internal/mempool"
	"github.com/cti97/b10coincom/internal/rpc"
	"github.com/cti97/b10coincom/internal/simnet"
	"github.com/cti97/b10coincom/internal/transport"
	"github.com/cti97/b10coincom/internal/transport/tcp"
	"github.com/cti97/b10coincom/internal/types"
	"github.com/cti97/b10coincom/internal/wire"
)

const (
	// Round timeouts in WALL milliseconds. The base is the wait the committee
	// grants one round before the ladder starts; escalation is the ladder.
	//
	// THE BASE IS NOT A BLOCK INTERVAL. A round commits the moment its votes
	// arrive, so a larger base costs no throughput; it only bounds how long a
	// round WAITS. The shipped value rose from 200 ms to 2 s because a missed
	// 200 ms deadline is what starts the round-divergence ratchet on a real
	// WAN (docs/bug-2026-11-16-round-divergence-ratchet.md): the live path
	// measured 8-35 ms RTT with ~20 ms jitter, and one TCP retransmit costs an
	// RTO of ~230 ms - already past the old deadline. 2 s is ~10x that worst
	// case. The step stays at 100 ms on purpose: it dominates the deadline at
	// high rounds (round 100 is ~12 s either way), so the ladder's catch-up
	// slope - the reason the step exists - is unchanged, while far fewer
	// divergences start at all.
	consensusTimeoutBaseMS = int64(2000)
	consensusTimeoutStepMS = int64(100)

	// defaultTickEvery is the driver's tick cadence: well inside one round's
	// timeout, so a proposal's propose phase runs before its timer fires.
	defaultTickEvery = 50 * time.Millisecond
	// defaultWaveEvery is the HELLO/catch-up cadence. Peer heights travel as
	// signed hints; a node that falls behind learns within one wave and
	// pulls, so this is the reconnect-to-consensus latency, not a
	// correctness parameter.
	defaultWaveEvery = 500 * time.Millisecond

	// networkedMempoolCapacity is each networked validator's pool. The driver
	// takes from it for proposals; the node's RPC fills it.
	networkedMempoolCapacity = 1000

	// syncWorkers and syncQueueDepth bound the async BLOCK_SYNC server (audit
	// C-4): requests are served on their own goroutines so a slow answer
	// cannot hold the transport's dispatch lock, the pool is small so a flood
	// cannot spend the node's CPU on serving, and the queue is bounded so the
	// work waiting to be served has a ceiling. A full queue is a dropped
	// request - the asker reads silence and retries on a later wave.
	syncWorkers    = 2
	syncQueueDepth = 16

	// peerHeightTTL is how many waves a HELLO's height stays usable without
	// being refreshed. A peer that vanished stops being selected within this
	// many waves rather than holding its old entry forever (audit C-6).
	peerHeightTTL = 4
	// peerDemoteWaves is how many waves a peer is skipped after a pull from
	// it failed to substantiate the height it announced. This is the rotation
	// that stops one lying member from monopolising every catch-up wave
	// (audit C-6).
	peerDemoteWaves = 4
)

// timeoutsMS is the resolution rule for the consensus round ladder's two
// wall-clock values: a caller's positive setting wins, zero (or anything below
// it) takes the shipped default. It is a function so a test can pin the rule
// without starting a node and waiting for a socket to prove it.
func timeoutsMS(base, step int64) (int64, int64) {
	if base <= 0 {
		base = consensusTimeoutBaseMS
	}
	if step <= 0 {
		step = consensusTimeoutStepMS
	}
	return base, step
}

// ValidatorConfig configures one networked validator. It has two modes:
//
//   - GENESIS-FILE MODE (real keys): Genesis names the shared committee
//     document (public keys) and Key is THIS validator's held private key.
//     The seat is the position its public key occupies in that document. A
//     key that is in neither that document nor the committee at the chain's
//     head+1 REFUSES TO START (audit A-1): silently signing as a seat the
//     key does not hold is the exact failure the committee file exists to
//     prevent. A key that joined the committee AFTER genesis - bonded, and
//     seated by an epoch boundary the chain has already crossed - is admitted
//     through the head+1 half (audit RT-1), because rotation-in is exactly
//     the seat the consensus layer already knows how to use.
//   - FIXTURE MODE (devnet only): Genesis nil. The committee is the derived
//     simnet fixture (simnet.Committee(Validators), chain b10coin-simnet-N)
//     and the seat key is derived from the Index — which means every member
//     key is PUBLICLY DERIVABLE by anyone with the repository. This mode
//     exists for local development and the acceptance runs; callers must
//     mark it loudly (the CLI prints a warning) and never point it at a
//     network whose reach extends beyond the operator's own machines.
//
// Seats must be distinct - two processes claiming one seat are refused each
// other's connections by the transport's self-connection guard.
type ValidatorConfig struct {
	// Dir holds this validator's chain (its own directory; like simnet, one
	// directory per member).
	Dir string
	// Genesis is the shared committee document (nil: fixture mode). It
	// replaces the committee-size flag as the committee's source of truth.
	Genesis *genesis.Genesis
	// DisableRoundChange turns Stage B off for this seat (control runs only;
	// see consensus.Config.DisableRoundChange).
	DisableRoundChange bool
	// Key is this validator's Ed25519 private key. Required in genesis-file
	// mode; ignored (derived instead) in fixture mode.
	Key ed25519.PrivateKey
	// Checkpoint, when non-nil, is the RAW BYTES of a `bcoin checkpoint
	// export` file to install into Dir before this node first opens it (M7).
	// It is installed only after it verifies against this chain's genesis, and
	// chain.OpenResume refuses it when Dir already holds history, so importing
	// can never overwrite a chain.
	Checkpoint []byte
	// CheckpointTrust admits a checkpoint whose committee is NOT the genesis
	// committee (M8). It is a TRUST DOWNGRADE: such a file is verified only for
	// internal consistency - its own committee signed its own block whose
	// header commits its own state - which anyone can fabricate. It exists for
	// a node whose chain has rotated and which therefore cannot verify the
	// file against genesis. Only ever set from an explicit --checkpoint-trust.
	CheckpointTrust bool
	// CheckpointMaxAgeEpochs bounds a CheckpointTrust import, in epochs. Zero is
	// refused by the verifier: an unbounded trusted checkpoint is a permanent
	// fork-pin.
	CheckpointMaxAgeEpochs uint64
	// CheckpointLog, when set, receives the trusted-import warning. It is a seam
	// so the CLI can put the warning on stderr where systemd captures it, and so
	// a test can observe that the downgrade was announced rather than silent.
	CheckpointLog func(format string, args ...any)
	// RetainBlocks, when non-zero, bounds this node's history to that many
	// blocks (M7). Zero - the default - keeps everything, so every earlier
	// acceptance run is byte-identical.
	RetainBlocks uint64
	// EpochBlocks, when non-zero, overrides the FIXTURE genesis's epoch length
	// before it is hashed. It exists because the shipped fixture epoch is 1000
	// blocks: at the fixture committee's pace a M7 pruning scenario would need
	// ~5000 blocks, i.e. over an hour, before the first prune is possible. A
	// short epoch makes the same scenario minutes long, and the override is
	// refused with a genesis file - on a real chain the epoch is a property of
	// the shared document, and a flag that could move it would let two nodes
	// hash different chains from one file.
	EpochBlocks uint64
	// PruneLog, when set, receives one line per pruning pass and per refusal.
	// Nil keeps a library caller quiet; the CLI wires stderr.
	PruneLog func(format string, args ...any)
	// Index is this node's seat in the fixture committee (fixture mode
	// only; in genesis-file mode the seat is derived from the key and a
	// nonzero value here is refused as a contradiction). In genesis-file
	// mode the derived value is -1 when the key holds no GENESIS seat but is
	// admitted by the committee at head+1 (a validator that bonded after
	// genesis, audit RT-1); Seat reports that -1 and the per-height seat is
	// the chain's to answer.
	Index int
	// Validators is the fixture committee size (fixture mode only).
	Validators int
	// Listen is the P2P listen address; empty means "dial only". A node
	// behind NAT with a relay has no listener by design.
	Listen string
	// Advertise is the address PEER_EXCHANGE should advertise when Listen is a
	// wildcard bind ("0.0.0.0:7001", "[::]:7001") that names no reachable
	// endpoint (audit PX-8). It must be a literal IP:port - a hostname would
	// move the target after the receiver's policy has run - and it must not be
	// an unspecified or multicast address. A private or loopback address is
	// accepted: advertising it is the operator's statement about their own
	// network, and the RECEIVER's policy decides whether to dial it. Empty means
	// "advertise Listen, when Listen is concrete".
	Advertise string
	// Relay is the relay address (or addresses) to dial. Each is maintained
	// through the transport's relay mode - no ID read, registered under
	// tcp.RelayPeerName(addr) - so a stranger's frames through the relay can
	// neither name the connection nor silence it (audit N-1). Kept separate
	// from the direct peer list because the two dial modes differ by
	// construction; an address given as both a peer and a relay keeps
	// whichever registration it got first. A literal relay address is ALSO
	// reserved against peer hints (audit PX-6): a hint may not name the relay
	// this node dials, or the node would open a second, direct-mode connection
	// to it.
	Relay []string
	// RelayAccessToken, when non-empty, is the pre-shared key of the relay gate
	// (audit N-8, PX-3, D-1): on every relay dial the node answers the relay's
	// per-connection challenge with HMAC-SHA-256(token, challenge) and requires
	// HMAC-SHA-256(token, challenge ‖ answer) back before the link is
	// installed. The token is never sent on the wire. It is NOT a consensus
	// secret - the relay hashes bytes it is handed and decodes nothing - and an
	// empty value keeps the previous behaviour.
	RelayAccessToken []byte
	// AllowLocalPeerHints is the PEER_EXCHANGE admission exception: it permits a
	// hint naming a loopback, private or link-local address, which the default
	// policy refuses (see validatePeerHint). It exists because the acceptance
	// mesh runs every validator on one host behind 127.0.0.1, and because a
	// PRIVATE-RANGE deployment (a lab VLAN, a Docker bridge, a home network on
	// 10/8) has no public address to advertise either: without this every hint
	// such a node sends or receives is refused, so peer exchange can never link
	// anyone there (audit M-2 - the CLI flag --allow-local-peer-hints sets it,
	// and it is off unless the operator asks). It must never be set on a node
	// whose reach extends beyond the operator's own machines: it is the one
	// knob that turns a peer's hint into a dial at the operator's own network.
	AllowLocalPeerHints bool
	// TickEvery is the driver's tick cadence (zero: defaultTickEvery).
	TickEvery time.Duration
	// WaveEvery is the HELLO/catch-up cadence (zero: defaultWaveEvery).
	WaveEvery time.Duration
	// TimeoutBaseMS is this node's consensus round-0 timeout in wall
	// milliseconds (zero: consensusTimeoutBaseMS). It bounds how long a round
	// waits before the ladder starts; it is NOT a block interval, so widening
	// it costs no throughput. The CLI exposes it as --timeout-base for an
	// operator on a slower path than the shipped 2 s.
	TimeoutBaseMS int64
	// TimeoutStepMS is the ladder's per-round step in wall milliseconds
	// (zero: consensusTimeoutStepMS). It sets how fast the deadline grows and
	// therefore the rate at which a round divergence closes; raising it makes
	// each ladder step longer to wait out.
	TimeoutStepMS int64
}

// peerAttestation is what one peer's HELLO leaves behind (audit C-6): the
// highest height it has announced (a HIGH-WATER mark, never lowered - audit
// A-3), the highest height a pull from it actually reached, the wave it was
// last refreshed in, the wave until which selection skips it, and the transport
// name the latest FRESH HELLO arrived on (the address a pull is sent to).
type peerAttestation struct {
	height        uint64           // HIGHEST announced height; a stale replay cannot lower it (audit A-3)
	substantiated uint64           // highest height a pull from this peer reached (a HIGH-WATER mark: a transient failure never lowers it - F3)
	seen          uint64           // wave of the latest HELLO
	via           transport.PeerID // transport name the latest fresh HELLO arrived on
	// paths is every transport name a fresh HELLO from this member has arrived
	// on, each with its own demotion clock. A member can be heard on more than
	// one socket - its own dial, the relay, and (audit A-2) a socket that
	// another member relays its handshake through - and a pull that one socket
	// leaves unanswered says nothing about the others. Demoting the MEMBER for
	// one socket's silence is what let a relaying member starve a node of a
	// peer it could still reach; demoting the SOCKET rotates the pull to the
	// member's next path instead.
	paths map[transport.PeerID]*peerPath
}

// peerPath is one socket a member's HELLO has arrived on.
type peerPath struct {
	seen    uint64 // wave of the latest HELLO on this socket
	demoted uint64 // skip this socket while demoted > the current wave
}

// Validator is one running networked validator.
type Validator struct {
	cfg   ValidatorConfig
	g     *genesis.Genesis
	ch    *chain.Chain
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	pool  *mempool.Mempool
	sy    *consensus.Syncer
	rt    *consensus.MessageRouter
	ttp   *tcp.TcpTransport
	drvTP *driverTP
	cfgC  consensus.Config
	drv   *consensus.Driver
	// pruner bounds this node's history (M7); nil unless RetainBlocks was set.
	// pruneErr is the last refusal it reported, so a test (or a diagnostic)
	// can see WHY a node that was asked to prune still holds everything.
	pruner   *consensus.Pruner
	pruneErr error
	// pruneWake carries "a commit asked for a prune" from the driver's commit
	// hook to the prune goroutine. It exists because that hook runs on the
	// transport's DISPATCH goroutine, under the transport's dispatch lock: the
	// prune itself takes the validator mutex, and taking it there deadlocked
	// the node (2026-11-16) - the dispatch lock was held across a callback
	// waiting on v.mu, so every socket reader parked and the process stopped
	// reading frames while the relay kept forwarding. The hook therefore only
	// signals; pruneLoop does the work. Capacity 1 coalesces repeated commits
	// into one pending prune, which is exactly right: a prune that has not run
	// yet does not need to be requested twice.
	pruneWake chan struct{}
	// dedup is the router's seen-set (audit N-7): the wave loop Forget()s
	// below the committed height so a long-lived node does not accumulate
	// keys for every height it ever decided.
	dedup *transport.Dedup

	// mu serialises every driver operation (see the package-level rules above).
	mu sync.Mutex

	// peerH is the state each peer's HELLO leaves behind, keyed by the SIGNED
	// MEMBER IDENTITY (the HELLO's validator public key) - never by the
	// transport name (round 7, F1/F2). On a DIRECT link the transport name is
	// the peer's own handshake ID (forgeable - it is a routing key, not a
	// proof). Through a relay every frame arrives under the ONE fixed
	// connection name tcp.RelayPeerName(addr), which announces nothing about
	// who is behind it and is stable across reconnects (audit N-1: never
	// derived from any frame's bytes). Either way the name is shared - a relay
	// stranger and every honest member behind that relay carry it - so keying
	// selection or demotion on it attributes one member's failure to all of
	// them. A HELLO is signed and member-checked before it reaches here, so
	// the key is authenticated and a member can only ever own one entry: the
	// map is bounded by the committee size (F2), and demoting one member
	// leaves the honest members behind the same relay name untouched (F1's
	// granularity). Each entry remembers the transport name its latest HELLO
	// arrived on, which is where a pull for that member is sent.
	//
	// The state remembers more than the latest height (audit C-6): when the
	// announcement was last refreshed (so a vanished peer expires), how far a
	// pull from that member ever substantiated (so an announcement above what
	// it can serve is capped for selection), and until when the member is
	// demoted (so a member whose pull proved nothing is rotated away from).
	peerHMu sync.Mutex
	peerH   map[string]*peerAttestation
	// wave counts catch-up waves. It advances once per maybeCatchUp, and is
	// the clock peerHeightTTL and peerDemoteWaves are measured in.
	wave uint64

	// pull is the catch-up pull (from a height, to the adopted head): the
	// syncer's PullAndAdopt unless a test installs a seam. Nil means
	// v.sy.PullAndAdopt.
	pull func(from uint64) error

	// syncQ and syncWG are the bounded async BLOCK_SYNC server (audit C-4):
	// the router hands requests here instead of serving them on the
	// transport's dispatch goroutine.
	syncQ       chan transport.Message
	syncWG      sync.WaitGroup
	syncDropped atomic.Uint64

	// hints is the PEER_EXCHANGE dial book: the bounded set of addresses this
	// node learned from peers and the per-wave adoption window. peerAdd is the
	// ONE dial path it may use - tcp.TcpTransport.AddPeer (learned=false) or
	// AddLearnedPeer (learned=true) in a running node, and a recording seam in
	// the tests that must count dials without touching a network (it is a field
	// so a raw dial cannot hide inside the handler). learned is exactly the
	// distinction audit PX-2 requires: a learned dial is GATED by the transport
	// until a signed committee HELLO arrives, while a configured one is admitted
	// at install.
	hints   peerHints
	peerAdd func(addr string, learned bool) error
	// relayMu guards relayAddrs: the PARSED addresses of the relays this node
	// dials (audit PX-6). ConnectRelay may be called after StartValidator, so
	// the receive path reads a copy under this mutex rather than a field that
	// can grow underneath it.
	relayMu    sync.Mutex
	relayAddrs []netip.AddrPort
	// advertise is the --advertise override, already parsed and canonical
	// (audit PX-8); empty means "derive from the listener". advertiseWarned
	// makes the "listening but advertising nothing" line print once.
	advertise       string
	advertiseWarned atomic.Bool
	// peerRemove retires the maintainer for a learned address whose handshake
	// never completed (audit PX-1). It is a field for the same reason peerAdd
	// is: the policy test must be able to count retirements without a
	// network, and a raw RemovePeer must not hide inside the eviction path.
	peerRemove func(addr string) bool

	// The PEER_EXCHANGE observables. Adopted/refused/duplicate/over-budget
	// describe the node's receive policy; sent describes its own advertising.
	// None of them is a consensus signal (design decision 5).
	hintsSeen       atomic.Uint64
	hintsRefused    atomic.Uint64
	hintsDuplicates atomic.Uint64
	hintsAdopted    atomic.Uint64
	hintsOverBudget atomic.Uint64
	hintsEvicted    atomic.Uint64
	hintsSent       atomic.Uint64

	// adopted counts blocks brought in by catch-up pulls: the observable a
	// convergence test reads to prove the joiner ADOPTED rather than voted.
	adopted atomic.Uint64

	// framesIn counts verified consensus frames this node handed to its
	// driver. It is the "did peer frames arrive at all" half of the stall
	// report: a round with zero frames and a round whose frames were all
	// dropped by the engine look the same from the committed height, and they
	// are different faults. Read with atomic because route runs on several
	// transport reader goroutines.
	framesIn atomic.Uint64

	// lossEvery/lossSeen reproduce the 04/12 shape's ASYMMETRIC delivery: every
	// Nth decodable VOTE frame a seat receives is dropped before dispatch. A
	// clean cut cannot desynchronise seats (the timeout is a function of height
	// and round, so everyone walks one ladder); loss can, because different
	// seats miss different votes. Test-only: production never sets it.
	lossEvery atomic.Uint32
	lossSeen  atomic.Uint64
	droppedIn atomic.Uint64

	// closing gates the dispatch path: Close sets it (under mu, so a reader
	// goroutine already inside a driver operation finishes first), and every
	// route() afterwards refuses to touch the engine, the router or the
	// chain. This is the ordering that keeps a shutdown from tearing the
	// chain out from under a live dispatch - a socket transport's readers
	// exit only when their sockets die, which is AFTER Close has begun, and
	// the persisted-lock write a last dispatch would attempt against a
	// closed chain store panics (the panic is the persistence rule's, not
	// this bug's - the fix is to stop dispatching before closing).
	closing atomic.Bool

	// rebuildFailLogged is the once-per-failure-episode latch for the
	// post-adoption driver rebuild (audit N-8). A head+1 committee that cannot
	// be derived makes rebuildDriver fail on EVERY later wave, and the stale
	// engine keeps ticking at the pre-pull height until it can be rebuilt; the
	// first failure is the fact worth a log line, a line per wave is noise.
	// Guarded by mu, the lock rebuildDriver and this latch share; a successful
	// rebuild clears it so a later failure is reported again.
	rebuildFailLogged bool
	// prunedPullLogged latches the one-line diagnosis of a catch-up that
	// cannot succeed: this node is below a peer's pruning horizon. Cleared by
	// the next successful pull, so a later episode (after a restore) says it
	// again. See maybeCatchUp.
	prunedPullLogged bool

	// stall is the once-per-height stall reporter's memory (stall.go): the
	// height it last reported and whether it has reported there. Guarded by mu,
	// the same lock the driver it describes runs under.
	stall stallWatch

	// stop ends the loops; once closed, Close idempotence follows.
	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	closed   atomic.Bool
}

// driverTP is the Transport consensus.NewDriver registers over. Broadcast,
// Send, Peers and Close forward to the router (and through it to the real
// transport); OnMessage stores the driver's callback ATOMICALLY, because a
// rebuild happens under the driver mutex while reader goroutines may be
// mid-dispatch - the new callback and the frame in flight then pair up
// whichever way the atoms land, and both pairings are sound (a frame may be
// driven by the old engine for one message, exactly the stray vote a restart
// also emits).
type driverTP struct {
	inner transport.Transport
	msg   atomic.Pointer[func(transport.Message)]

	// voteMu guards the outgoing-vote heights recorded by Broadcast: the
	// observable a convergence test reads to tell "the returned member is
	// voting at the committee's current height again" from "a passenger
	// whose stale engine votes only at the height it parked at" - the
	// rebuild-skip failure shape leaves the chain healthy through pulls and
	// this node's vote-weight permanently out of the tally.
	voteMu      sync.Mutex
	voteHeights []uint64
}

func (l *driverTP) Broadcast(data []byte) error {
	if v, err := consensus.DecodeVote(data); err == nil {
		l.voteMu.Lock()
		l.voteHeights = append(l.voteHeights, v.Height)
		l.voteMu.Unlock()
	}
	return l.inner.Broadcast(data)
}
func (l *driverTP) Send(p transport.PeerID, d []byte) error { return l.inner.Send(p, d) }

// VotedHeights copies the recorded outgoing-vote heights.
func (l *driverTP) VotedHeights() []uint64 {
	l.voteMu.Lock()
	defer l.voteMu.Unlock()
	return append([]uint64(nil), l.voteHeights...)
}
func (l *driverTP) Peers() []transport.PeerID            { return l.inner.Peers() }
func (l *driverTP) Close() error                         { return l.inner.Close() }
func (l *driverTP) OnMessage(fn func(transport.Message)) { l.msg.Store(&fn) }

// StartValidator brings up one validator: opens its chain on the committee
// genesis, admits this validator's key (a genesis seat, or - audit RT-1 - a
// seat in the committee at head+1), builds the consensus stack over a real TCP
// transport, and starts the tick and wave goroutines. It does NOT dial: call
// Connect once the committee's addresses are known (the CLI does it right
// after; the mesh tests collect every listener's port first).
func StartValidator(cfg ValidatorConfig) (*Validator, error) {
	var g *genesis.Genesis
	seat := cfg.Index
	switch {
	case cfg.Genesis != nil:
		// Genesis-file mode. Contradictory fixture fields are refused, not
		// ignored: a flag set alongside --genesis names a committee the file
		// did not choose, and a flag that lies about which committee runs is
		// worse than an error.
		if cfg.Index != 0 || cfg.Validators != 0 {
			return nil, fmt.Errorf("devnet: the committee comes from the genesis file; --index and --validators are fixture-mode flags and must not be set alongside it")
		}
		if cfg.EpochBlocks != 0 {
			return nil, fmt.Errorf("devnet: --epoch-blocks overrides the FIXTURE genesis and means nothing alongside --genesis: the shared committee file owns the epoch length, and two nodes that disagreed about it would hash different chains")
		}
		if cfg.Key == nil {
			return nil, fmt.Errorf("devnet: a genesis-file committee needs this validator's key: give a key file's private key (see b10coin keygen)")
		}
		g = cfg.Genesis
		pub, _ := cfg.Key.Public().(ed25519.PublicKey)
		// The genesis position, or -1 for a key that joined the committee
		// AFTER genesis (audit RT-1). A -1 is not a refusal here: whether the
		// key is allowed to run depends on the chain this node holds, which
		// is not open yet. See the admission below.
		seat = genesis.SeatOfPubKey(g.Validators, pub)
		// Normalise the config so the seat reporting (Seat) reflects the
		// DERIVED seat, not the fixture flag that was correctly zero. A
		// rotated-in key has no genesis position and keeps -1.
		cfg.Index = seat
	case cfg.Validators >= 1 && cfg.Validators <= 255 && cfg.Index >= 0 && cfg.Index < cfg.Validators:
		// Fixture mode, as before M4 A-1: derived committee, derived keys.
		g = simnet.Committee(cfg.Validators)
		// M7's fixture-only epoch override. Applied BEFORE the genesis is
		// hashed (the chain ID and every root derive from it), and refused
		// alongside a real committee file, where the epoch is the document's.
		if cfg.EpochBlocks != 0 {
			if cfg.EpochBlocks < 2 {
				return nil, fmt.Errorf("devnet: a fixture epoch of %d blocks is below the floor of 2: one-block epochs are a test fixture of the state machine, not a chain to run a node on", cfg.EpochBlocks)
			}
			g.Params.EpochBlocks = cfg.EpochBlocks
		}
	default:
		return nil, fmt.Errorf("devnet: fixture committee size must be 1..255 and the seat in range, got size %d seat %d", cfg.Validators, cfg.Index)
	}
	n := len(g.Validators)
	// --advertise (audit PX-8): what PEER_EXCHANGE says when the listener is a
	// wildcard bind. It is validated HERE as well as in the CLI because this is
	// the function a library caller reaches; the same rules apply - a literal
	// IP:port, a real port, not unspecified, not multicast - and a node with no
	// listener has nothing to receive the dial the advertisement asks for.
	advertise := ""
	if cfg.Advertise != "" {
		if cfg.Listen == "" {
			return nil, fmt.Errorf("devnet: advertise %q names the address peers should dial, but this node has no listener to receive them: give Listen as well", cfg.Advertise)
		}
		ap, err := netip.ParseAddrPort(strings.TrimSpace(cfg.Advertise))
		if err != nil {
			return nil, fmt.Errorf("devnet: advertise %q is not a literal IP:port (a hostname would move the target after a peer checked it): %w", cfg.Advertise, err)
		}
		ip := canonicalHintAddr(ap.Addr())
		if ap.Port() == 0 {
			return nil, fmt.Errorf("devnet: advertise %q has port 0; give the port a peer should dial", cfg.Advertise)
		}
		if ip.IsUnspecified() {
			return nil, fmt.Errorf("devnet: advertise %q names an unspecified address, which is exactly what it is meant to replace", cfg.Advertise)
		}
		if ip.IsMulticast() {
			return nil, fmt.Errorf("devnet: advertise %q names a multicast address, which no peer can dial", cfg.Advertise)
		}
		advertise = netip.AddrPortFrom(ip, ap.Port()).String()
	}
	if cfg.TickEvery <= 0 {
		cfg.TickEvery = defaultTickEvery
	}
	if cfg.WaveEvery <= 0 {
		cfg.WaveEvery = defaultWaveEvery
	}
	cfg.TimeoutBaseMS, cfg.TimeoutStepMS = timeoutsMS(cfg.TimeoutBaseMS, cfg.TimeoutStepMS)

	priv := cfg.Key
	if priv == nil {
		priv = simnet.ValidatorKey(seat)
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	// The belt over the seat selection: whatever mode chose the key, the
	// engine signs with the key at this committee POSITION, so the position's
	// listed public key must be this key's. (In fixture mode the derived key
	// trivially matches; in genesis-file mode the seat was found BY the key,
	// so this can only fire on a constructed-by-hand genesis. It is here so
	// that no future seat-selection path can ever pair a position with a
	// different key silently.) A rotated-in key has no genesis position to
	// belt: its seat is judged by the chain below, exactly as the driver
	// judges every later height.
	if seat >= 0 {
		if n <= seat {
			return nil, fmt.Errorf("devnet: committee seat %d out of range 0..%d", seat, n-1)
		}
		if string(g.Validators[seat].PubKey) != string(pub) {
			return nil, fmt.Errorf("devnet: committee seat %d holds a key that is not this validator's", seat)
		}
	}

	// The committee's power cap: the spec's 1/4 for four or more members,
	// 1/1 below (small fixtures cannot satisfy 1/4). Sized by the committee
	// that actually runs, whatever named it. The DRIVER recomputes it for the
	// per-height committee (a rotation can change the seat count); this is the
	// startup sanity check on the GENESIS set, and both use the one rule.
	capNum, capDen := consensus.PowerCapFor(n)
	ccfg := consensus.Config{
		Committee:   g.Validators,
		TimeoutBase: cfg.TimeoutBaseMS,
		TimeoutStep: cfg.TimeoutStepMS,
		PowerCapNum: capNum, PowerCapDen: capDen,
		DisableRoundChange: cfg.DisableRoundChange,
	}
	if err := ccfg.Validate(); err != nil {
		return nil, err
	}

	// M7: retention is validated BEFORE anything is opened, so a value below
	// the floor is a startup refusal rather than a prune that fails later.
	if err := consensus.ValidateRetain(cfg.RetainBlocks, g.Params.EpochBlocks); err != nil {
		return nil, err
	}
	// A checkpoint handed to the CLI is VERIFIED FIRST and installed second:
	// a file that does not prove a quorum commitment of the state it carries
	// must never reach the data directory, where a later start would try to
	// resume from it.
	//
	// TWO VERIFIERS, and the difference is the whole of M8. By default the file
	// must prove a quorum of the GENESIS committee (consensus.VerifyCheckpoint,
	// M7 unchanged). With CheckpointTrust the file may instead carry a rotated
	// committee and is verified only against ITSELF, plus a hard age bound; the
	// operator asked for that downgrade explicitly, and the warning below says
	// so on stderr rather than leaving it in a doc.
	var resume *chain.ResumeState
	if len(cfg.Checkpoint) > 0 {
		cp, err := consensus.DecodeCheckpoint(cfg.Checkpoint)
		if err != nil {
			return nil, err
		}
		if cfg.CheckpointTrust {
			resume, err = consensus.VerifyTrustedCheckpoint(g, cp, consensus.TrustPolicy{MaxAgeEpochs: cfg.CheckpointMaxAgeEpochs})
			if err != nil {
				return nil, err
			}
			if cfg.CheckpointLog != nil {
				cfg.CheckpointLog("%s", consensus.TrustStatement(cp))
			}
		} else {
			resume, err = consensus.VerifyCheckpoint(g, cp)
			if err != nil {
				return nil, err
			}
		}
		if err := consensus.InstallCheckpoint(cfg.Dir, cp); err != nil {
			return nil, err
		}
	} else {
		// A PRUNED directory carries its own checkpoint (M7). ResumeForDir
		// returns nil for an ordinary chain, so this changes nothing unless the
		// node was actually pruned; chain.OpenResume then enforces that the
		// checkpoint sits exactly on the retained history's base.
		own, err := consensus.ResumeForDir(g, cfg.Dir)
		if err != nil {
			return nil, err
		}
		resume = own
	}
	ch, err := chain.OpenResume(g, cfg.Dir, resume)
	if err != nil {
		return nil, err
	}
	// ROTATION-IN ADMISSION (audit RT-1). A key that is not in the genesis
	// list may still run this node: if it holds a seat in the committee that
	// judges the height this node will extend from - head+1, the height the
	// driver's first engine judges - it can vote there, and refusing it is
	// exactly the entry-point hole that left a bonded outsider's seat with no
	// signer while its power silently raised the quorum bar.
	//
	// The check is made AFTER the chain is opened because the seat is a
	// function of COMMITTED STATE, not of the genesis document: only the
	// chain can answer it. It is head+1 and not "any height" on purpose. A
	// key bonded but not yet seated (its epoch boundary has not arrived) has
	// no voting duty yet and no chain that can judge it either; it must be
	// started after the boundary that seats it, which is what the end-to-end
	// test does. The genesis list stays the driver's base config
	// (ccfg.Committee above) exactly as before - this decides WHO MAY RUN,
	// not who may sign.
	if g != nil && seat < 0 {
		next := ch.Height() + 1
		vals, cerr := ch.CommitteeAt(next)
		if cerr != nil || genesis.SeatOfPubKey(vals, pub) < 0 {
			_ = ch.Close()
			// THE refusal: a key outside both the genesis committee and the
			// committee at head+1 must not sign as any seat, and there is no
			// seat-zero default to fall back to. Say what was checked and
			// what fixes it.
			reason := "holds no seat there"
			if cerr != nil {
				reason = "the committee for that height cannot be derived: " + cerr.Error()
			}
			return nil, fmt.Errorf("devnet: refusing to start: this validator's public key (%x) is not listed in the committee's genesis (%d seats named) and %s in the committee at height %d; a member key must be generated per machine (b10coin keygen) and its public key added to the file every validator shares, or the key must be bonded and seated by the epoch boundary it starts after",
				pub, len(g.Validators), reason, next)
		}
	}
	// The per-height committee source (M5 Task 3): every engine this driver
	// builds asks the chain for the epoch's seats, and every other reader
	// (router membership, certificate gate, HELLO admission, BLOCK_SYNC) asks
	// the same chain. Committee above stays the genesis set - the base a
	// driver's membership gate checks - and is never the set used to judge a
	// height once this seam is wired.
	ccfg.CommitteeFor = ch.CommitteeAt
	// admitHello is the transport's admission policy (audit N-3/N-7, PX-2, A-2):
	// a GATED connection - an accepted inbound socket, and now also a dial this
	// node made because a PEER advertised the address - becomes a peer only once
	// it has delivered a HELLO signed by a member of THIS chain's committee and
	// bound to THIS socket. Before that it is absent from Peers(), receives no
	// Broadcast, and its frames never reach the router - so a scanner, a
	// misconfigured node, or a stranger whose address reached the dial book
	// cannot make this validator copy every broadcast for it. The policy lives
	// here, not in the transport, because it needs the committee and the chain
	// id; the transport only calls it.
	//
	// TWO checks carry the socket binding, and both are load-bearing:
	//
	//   - the binding equality binds the signature to BOTH ends of this socket
	//     (audit A-2). A captured member HELLO replayed on a hint-dialled socket
	//     is a VALID Ed25519 signature, so it fails here before membership or
	//     verification work. helloBinding is the transport's pair: the PEER's
	//     fresh 32-byte challenge followed by ours, the honest peer learned both
	//     in the commit-then-reveal handshake and signed them into its HELLO.
	//     ONE challenge was not enough (the PX-2 shape): the peer CHOOSES the
	//     challenge it sends this node, so a member could send a third node's
	//     challenge, collect this node's HELLO signed over it, and replay that
	//     signature onto the third node's socket. The peer's own half is the
	//     one it cannot make a third node generate for it, and the handshake is
	//     what stops a member on two sockets from choosing each half after
	//     seeing the other (tcp.exchangeNonce): this equality is only as strong
	//     as that ordering;
	//   - the validator key must not be OUR OWN. The transport sends this node's
	//     HELLO to a gated socket it dialled (the peer needs it to admit us), so
	//     a hostile peer can echo it straight back. That frame verifies
	//     perfectly, and it proves nothing about the sender: a peer cannot be
	//     this node (self-connections are refused at the ID handshake), so our
	//     own signature is never a stranger's credential. (It also fails the
	//     binding check by construction, because our HELLO names the challenges
	//     in the other order; this check keeps the reason explicit.)
	//
	// Membership is per the committee of the HEIGHT THE HELLO ANNOUNCES (M5
	// rotation), widened by committeeMemberAt to the genesis and head sets so
	// the rotation does not lock out the peers it creates. Admission is a DoS
	// bound, never a safety gate: every admitted frame still faces the
	// router's per-height membership, and every adopted block the certificate
	// gate.
	//
	// THE RESIDUAL, beside the claim rather than elsewhere: this binding ties a
	// HELLO to the two challenges of a socket, NOT to an identity. On a RELAY
	// connection both halves are empty - one socket carries every member's
	// frames - so any party can present any member's genuine HELLO, and
	// recordHeight only limits that to "cannot lower". A party that controls the
	// byte stream of a DIRECT socket (a transparent proxy at an address the
	// operator dialled) can carry a genuine handshake through and forward
	// whatever it likes, so its frames are indistinguishable from the peer's.
	// No equality check can close either; both are the plaintext/relay boundary.
	admitHello := func(frame []byte, helloBinding []byte) bool {
		h, err := wire.DecodeHello(frame)
		if err != nil {
			return false
		}
		if h.ChainID != g.ChainID {
			return false
		}
		if bytes.Equal(h.Validator, pub) {
			return false // our own HELLO is not a peer's proof (see above)
		}
		if !bytes.Equal(h.Nonce, helloBinding) {
			return false // signed for another socket (audit PX-2, A-2)
		}
		if !committeeMemberAt(ch, g, h.Validator, h.Height) {
			return false
		}
		hh := helloHash(h)
		return crypto.Verify(h.Validator, hh[:], h.Sig)
	}
	// The transport name this node announces. A genesis seat keeps the "vN"
	// form every deployment and test already names it by. A key that joined
	// after genesis has no genesis position, and reusing a committee index
	// would collide with the genesis validator that still holds that name -
	// a name collision is a self-connection refusal for one side and a
	// registry fight for the other - so the name is derived from the key:
	// stable across restarts, outside the "vN" space, and distinct for every
	// key.
	localID := transport.PeerID(fmt.Sprintf("v%d", cfg.Index))
	if cfg.Index < 0 {
		localID = transport.PeerID(fmt.Sprintf("k%x", pub[:6]))
	}
	tp, err := tcp.New(tcp.Options{
		LocalID:          localID,
		Admit:            admitHello,
		RelayAccessToken: cfg.RelayAccessToken,
	})
	if err != nil {
		_ = ch.Close()
		return nil, err
	}
	if cfg.Listen != "" {
		if err := tp.Listen(cfg.Listen); err != nil {
			_ = tp.Close()
			_ = ch.Close()
			return nil, fmt.Errorf("devnet: P2P listen on %s: %w", cfg.Listen, err)
		}
	}

	pool := mempool.New(networkedMempoolCapacity, g.Hash(), ch.AdmissionHead)
	sy := consensus.NewSyncer(ch, tp, priv)
	// The pruned-range notice goes to the operator's log, where systemd keeps
	// it: a node that cannot serve below its horizon must SAY so (M7, plan §6),
	// and the syncer throttles the line itself.
	sy.Log = cfg.PruneLog
	if sy.Log == nil {
		sy.Log = func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }
	}
	rt := consensus.NewMessageRouter(sy)
	rt.SendReply = tp.Send
	// The seen-set for VERIFIED consensus messages (audit N-7). The router
	// consults it strictly after verification, so a forged frame cannot
	// poison an honest vote's key; the wave loop Forget()s below the committed
	// height so the set stays bounded, and the set itself is height-sharded.
	dedup := transport.NewDedup(0)
	rt.Dedup = dedup
	// The driver sees the DRIVER transport (sends go straight to tcp; the
	// OnMessage registration is swallowed into the atomic slot route()
	// invokes), never the raw transport, or NewDriver's registration would
	// overwrite the router's.
	dtp := &driverTP{inner: tp}
	drv, err := consensus.NewDriver(ccfg, ch, priv, dtp, pool)
	if err != nil {
		_ = tp.Close()
		_ = ch.Close()
		return nil, err
	}
	// CommitWitness: every commit this node makes is archived with its
	// precommit votes, so the chain it holds is pullable by a catching-up
	// peer (Design Decision 8). Without it, Answer refuses every range.
	drv.CommitWitness = sy.RecordCommit
	var pruner *consensus.Pruner
	if cfg.RetainBlocks > 0 {
		pruner, err = consensus.NewPruner(cfg.Dir, cfg.RetainBlocks)
		if err != nil {
			_ = tp.Close()
			_ = ch.Close()
			return nil, err
		}
		pruner.Log = cfg.PruneLog
	}

	v := &Validator{
		cfg:    cfg,
		g:      g,
		ch:     ch,
		priv:   priv,
		pub:    pub,
		pool:   pool,
		sy:     sy,
		rt:     rt,
		ttp:    tp,
		drvTP:  dtp,
		cfgC:   ccfg,
		drv:    drv,
		dedup:  dedup,
		pruner: pruner,
		// The learned-address book starts empty; nothing is dialled from a hint
		// until a peer advertises it through an attested connection.
		hints: peerHints{
			learned:  make(map[string]*learnedHint),
			sources:  make(map[string]int),
			connKeys: make(map[transport.PeerID][]byte),
		},
		// A hint is a dial this node makes because a PEER chose the address, not
		// the operator: AddLearnedPeer keeps the connection GATED until a signed
		// committee HELLO bound to its nonce arrives (audit PX-2).
		peerAdd: func(addr string, learned bool) error {
			if learned {
				return tp.AddLearnedPeer(addr)
			}
			return tp.AddPeer(addr)
		},
		peerRemove: tp.RemovePeer,
		peerH:      make(map[string]*peerAttestation),
		syncQ:      make(chan transport.Message, syncQueueDepth),
		stop:       make(chan struct{}),
		pruneWake:  make(chan struct{}, 1),
		advertise:  advertise,
	}
	// A BLOCK_SYNC request is answered by the bounded worker pool, never on
	// the transport's dispatch goroutine (audit C-4): serving one costs disk
	// reads and quorum-many verifies per height, and that work on the
	// dispatch goroutine would hold every consensus frame behind it.
	// M7: bound the data directory when asked, on the commit path. The pruner
	// is installed on the driver only when one was configured, so a node that
	// was not asked to prune has no hook at all.
	if v.pruner != nil {
		drv.HistoryPruner = v.maybePrune
	}
	rt.AsyncServe = v.enqueueSync
	tp.OnMessage(v.route)
	// The router's height observer: the wave loop pulls from what this sees.
	rt.OnHello = v.observeHello
	// The mesh hint's observer. It applies the dial policy and calls AddPeer;
	// it runs on the transport's dispatch goroutine, so it stays bounded - see
	// observePeerExchange.
	rt.OnPeerExchange = v.observePeerExchange
	// The configured relays, registered BEFORE any hint can arrive: their
	// parsed addresses are reserved against hints (audit PX-6) and their
	// maintainers start here. Doing it in this order means the window between
	// "listening for peers" and "knows its own relay" does not exist.
	if len(cfg.Relay) > 0 {
		if err := v.ConnectRelay(cfg.Relay...); err != nil {
			_ = tp.Close()
			_ = ch.Close()
			return nil, err
		}
	}
	for i := 0; i < syncWorkers; i++ {
		v.syncWG.Add(1)
		go v.syncWorker()
	}
	v.wg.Add(2)
	go v.tickLoop()
	go v.waveLoop()
	if v.pruner != nil {
		// Only a node asked to prune pays for the goroutine, and the driver's
		// commit hook signals it instead of running the prune on the dispatch
		// goroutine (see maybePrune).
		v.wg.Add(1)
		go v.pruneLoop()
	}
	return v, nil
}

// Connect adds DIRECT peer addresses to this validator's permanent dial
// list. The maintainer dials and redials with backoff, so a peer that is not
// up yet is waited for, not failed.
func (v *Validator) Connect(addrs ...string) error {
	for _, a := range addrs {
		if a == "" {
			continue
		}
		if err := v.ttp.AddPeer(a); err != nil {
			return err
		}
	}
	return nil
}

// SetVoteLoss drops every Nth decodable vote frame this seat receives, 0
// disabling it. It is the lossy-delivery seam: unlike DropLink it does not cut
// a link, so both sides stay alive and only some of what they say is lost -
// which is the condition under which rounds actually diverge in the field.
func (v *Validator) SetVoteLoss(everyN int) {
	if everyN < 0 {
		everyN = 0
	}
	v.lossEvery.Store(uint32(everyN))
}

// VotesDropped reports how many vote frames this seat discarded through
// SetVoteLoss - the evidence a lossy run really was lossy.
func (v *Validator) VotesDropped() uint64 { return v.droppedIn.Load() }

// DropLink cuts this seat's link to addr and stops the maintainer redialling
// it. It is the scenario seam the 04/12 shape needs: RemovePeer closes the
// socket the transport holds and ends its dial loop, so the link stays down
// until HealLink. It cuts ONE direction - the peer still holds its own socket -
// which is exactly the asymmetric drop the incident had (frames kept arriving
// at the seat that could not be heard).
func (v *Validator) DropLink(addr string) error {
	v.ttp.RemovePeer(addr)
	return nil
}

// HealLink restores a dropped link: the address is registered again and the
// maintainer redials with its usual backoff.
func (v *Validator) HealLink(addr string) error { return v.ttp.AddPeer(addr) }

// ConnectRelay registers relay addresses: the same permanent maintainer and
// backoff as Connect, but through the transport's RELAY dial mode - the
// connection announces NO identity at all (a relay link reads none: the link
// is named relay:<addr> from the address dialled, so no frame the relay
// forwards can be mistaken for the peer's identity, audit N-1) and, with a
// token, opens by answering the relay's challenge. The CLI's --relay lands
// here. Each address is ALSO RESERVED against peer hints (audit PX-6), and the
// reservation is taken
// BEFORE the dial: no hint racing this call can name the relay and open a
// second, direct-mode connection to it.
func (v *Validator) ConnectRelay(addrs ...string) error {
	for _, a := range addrs {
		if a == "" {
			continue
		}
		v.reserveRelayAddr(a)
		if err := v.ttp.AddRelay(a); err != nil {
			return err
		}
	}
	return nil
}

// Addr reports the P2P listener's address ("ip:port"), or "" when the
// validator does not listen.
func (v *Validator) Addr() string {
	if a := v.ttp.Addr(); a != nil {
		return a.String()
	}
	return ""
}

// Height reports this validator's chain height (committed blocks only).
func (v *Validator) Height() uint64 { return v.ch.Height() }

// Round reports the round this validator's current consensus engine is in,
// read under the driver mutex so a poller in another goroutine sees the engine
// the driver is actually using. See consensus.Driver.Round for why a stalled
// run needs it: the committed height alone cannot distinguish a parked node
// (AppendRefused, a round that stopped) from one churning its round ladder past
// the committee's.
// AnnouncementsFollowed counts the rounds this seat entered because a peer
// announced them (Stage B), as opposed to walking to them on its own timeouts.
func (v *Validator) AnnouncementsFollowed() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.drv == nil {
		return 0
	}
	return v.drv.AnnouncementsFollowed()
}

func (v *Validator) Round() uint32 {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.drv == nil {
		return 0
	}
	return v.drv.Round()
}

// AppendRefused reports whether this validator's driver has parked: its engine
// committed a block the chain refused, so it has stopped offering that height
// and will not advance past it (Design Decision 8). A false here on a node that
// is not advancing is the other half of the diagnosis - the height is
// undecidable, not refused.
func (v *Validator) AppendRefused() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.drv != nil && v.drv.AppendRefused()
}

// Seat reports this validator's GENESIS committee index (genesis-file mode
// derives it from the key's position; fixture mode stores it). It is -1 for a
// key that joined after genesis (audit RT-1): such a key's seat is a per-epoch
// property of committed state, so it is read from Chain().CommitteeAt for the
// height in question rather than reported as one fixed number.
func (v *Validator) Seat() int { return v.cfg.Index }

// Chain exposes the validator's chain for tests and the CLI's RPC server.
func (v *Validator) Chain() *chain.Chain { return v.ch }

// Pool exposes the validator's mempool for the CLI's RPC server.
func (v *Validator) Pool() *mempool.Mempool { return v.pool }

// SigningKey returns a COPY of the validator public key this node signs blocks
// with. The RPC server takes it so POST /tx can tell a client when that key
// holds no committee seat at the height a transaction would need (testrun S-2):
// proposals are built from the local pool, so on an unseated node admission is
// the last thing that happens to a transaction. A copy, not the field: the
// key is this node's identity and no caller gets to edit it in place.
// ConsensusStatus reports this validators consensus state for /status: the
// round and step it is in, the lock it holds, and the heights the seats it can
// hear from last announced.
//
// It exists because the audit (2026-11-30, F-5) found that the ONLY way to read
// all three seats at the same instant was to tail rounds.log and locks.log by
// hand on each host - which nobody does during a stall, so every stall was
// diagnosed after the fact from a single seat's line. One GET /status per seat
// now answers "who is where, and who is locked" in the same second.
//
// Read-only: it takes the driver mutex through the accessors it calls, and it
// changes no state.
func (v *Validator) ConsensusStatus() *rpc.ConsensusStatus {
	if v.drv == nil {
		return nil
	}
	head := v.ch.Height()
	st := &rpc.ConsensusStatus{Height: head, Round: v.drv.Round(), Step: v.drv.DiagStep().String()}
	if round, id, ok := v.drv.LockInfo(); ok {
		st.Lock = &rpc.ConsensusLock{Height: head, Round: round, Block: fmt.Sprintf("%x", id[:4])}
	}
	// The board is the same one the stall line renders, so /status and the log
	// line can never disagree about which seats were heard from.
	if b, err := v.stallQuorum(head + 1); err == nil {
		for _, p := range b.heard {
			st.Peers = append(st.Peers, rpc.ConsensusPeer{Seat: p.Seat, Height: p.Height})
		}
	}
	return st
}

func (v *Validator) SigningKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), v.pub...)
}

// BlocksAdopted counts blocks the catch-up pull brought in. A convergence
// test reads it to distinguish "adopted the committee's blocks" from "voted
// its way up", which an empty chain can never do.
func (v *Validator) BlocksAdopted() uint64 { return v.adopted.Load() }

// PeerCount reports the transport's current connection count (diagnostics;
// the star-through-relay shape connects by ONE name that is not a validator).
func (v *Validator) PeerCount() int { return len(v.ttp.Peers()) }

// VotedHeights reports the heights of the consensus votes this validator has
// put on the wire (its driver's own votes). A member that returned from
// catch-up must vote at the committee's current height again; that is what
// the returning-weight assertions read.
func (v *Validator) VotedHeights() []uint64 { return v.drvTP.VotedHeights() }

// FramesIn reports how many verified consensus frames this validator handed to
// its driver. Together with the router counters it separates "no frames
// arrived" from "frames arrived and were refused, duplicated, or dropped by
// the engine": a zero here on a node with peers is a delivery fault, a
// nonzero here with zero tallied votes is a judging fault.
func (v *Validator) FramesIn() uint64 { return v.framesIn.Load() }

// Step reports the driver's current consensus step, read under the driver
// mutex exactly as Round and AppendRefused are. On a stalled node "propose"
// with no proposal received is a different fault from "prevote" with a tally
// short of quorum.
func (v *Validator) Step() consensus.Step {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.drv == nil {
		return consensus.StepPropose
	}
	return v.drv.DiagStep()
}

// DiagRounds returns a copy of the driver's bounded recent-round history: the
// proposer drawn, whether a proposal arrived, what the engine prevoted, and
// the two tallies per round. See consensus.Driver.Observe.
func (v *Validator) DiagRounds() []consensus.DiagRound {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.drv == nil {
		return nil
	}
	// Fold the engine's CURRENT state into the ring before copying it. The
	// harness observes after every operation, so this is normally a no-op;
	// it guarantees a poll taken between two ticks never reports a round
	// older than the engine it is looking at.
	v.drv.Observe()
	return v.drv.DiagRounds()
}

// DiagCounters reports the engine's frame-drop counters (per height).
func (v *Validator) DiagCounters() consensus.DiagCounters {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.drv == nil {
		return consensus.DiagCounters{}
	}
	return v.drv.DiagCounters()
}

// Quorum reports the quorum threshold at the height the engine is judging.
func (v *Validator) Quorum() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.drv == nil {
		return 0
	}
	return v.drv.DiagQuorum()
}

// TotalPower reports the committee's total voting power at the height the
// engine is judging; printed beside Quorum so a power sum means something.
func (v *Validator) TotalPower() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.drv == nil {
		return 0
	}
	return v.drv.DiagTotalPower()
}

// Router counters. They are atomics on the router and safe to read from the
// poll goroutine; the report prints them per validator because the refused and
// duplicate counts are per node, not per committee.
func (v *Validator) RefusedBeforeVerify() uint64 { return v.rt.RefusedBeforeVerify() }
func (v *Validator) DuplicatesDropped() uint64   { return v.rt.DuplicatesDropped() }
func (v *Validator) UnknownDropped() uint64      { return v.rt.UnknownDropped() }

// route is the transport's OnMessage callback. It classifies by verified
// decode and, for consensus frames, hands the message to the active driver
// under mu - the serialisation that keeps the engine single-threaded across
// the tick goroutine and every reader goroutine.
func (v *Validator) route(m transport.Message) {
	if v.closing.Load() {
		return
	}
	if n := v.lossEvery.Load(); n > 0 {
		if _, err := consensus.DecodeVote(m.Data); err == nil {
			if v.lossSeen.Add(1)%uint64(n) == 0 {
				v.droppedIn.Add(1)
				return
			}
		}
	}
	if !v.rt.Route(m) {
		return
	}
	if f := v.drvTP.msg.Load(); f != nil {
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.closing.Load() {
			return
		}
		v.framesIn.Add(1)
		(*f)(m)
		// Record what the engine retained after this frame. The observe call
		// is diagnostic only and runs under the same lock as the driver
		// operation, so it can never read a half-driven engine.
		v.drv.Observe()
	}
}

// consensusClock is the driver's virtual-millisecond clock. It ACCUMULATES
// each real tick's full duration and converts the running total to
// milliseconds, rather than adding TickEvery/time.Millisecond per tick.
// The old form truncated a sub-millisecond TickEvery to zero, so the driver's
// clock never advanced and consensus time froze (audit O-11); accumulating
// means 5 ticks of 200µs advance the clock exactly as far as one 1ms tick.
type consensusClock struct{ elapsed time.Duration }

func (c *consensusClock) tick(every time.Duration) int64 {
	c.elapsed += every
	return int64(c.elapsed / time.Millisecond)
}

// tickLoop is the driver's clock: TickEvery of REAL time per tick, the
// monotonic counter the driver's virtual milliseconds read.
func (v *Validator) tickLoop() {
	defer v.wg.Done()
	ticker := time.NewTicker(v.cfg.TickEvery)
	defer ticker.Stop()
	var clock consensusClock
	for {
		select {
		case <-v.stop:
			return
		case <-ticker.C:
			now := clock.tick(v.cfg.TickEvery)
			v.mu.Lock()
			v.drv.Tick(now)
			v.drv.Observe()
			v.mu.Unlock()
			// After the driver work, and outside the lock it just released:
			// a node that has spent stallReportRounds rounds AND
			// stallReportAfter of the driver's clock at one height says so
			// once (stall.go) - with the reachable-quorum line when a quorum
			// should exist, and its own unreachable-quorum line when the
			// power it can see cannot make one. Logging is the only thing
			// this does, and a blocked stderr must not hold mu.
			if line, ok := v.stallReportOnce(); ok {
				log.Print(line)
			}
		}
	}
}

// waveLoop is the catch-up heartbeat: announce this node's height, then pull
// from the tallest peer known to be ahead of us. It also prunes the dedup
// seen-set below the committed height (audit N-7): Forget is bucket-grained,
// so this is O(live heights) and the set cannot grow with the run.
//
// Every peerExchangeEveryWaves-th wave it also advertises this node's listening
// address (PEER_EXCHANGE), which is what lets peers on the relay star find each
// other directly. The cadence is a BOUND, not a nicety: an advertisement per
// frame would make the message an amplifier, while a direct link is worth
// forming within seconds rather than instantly (design decision 5: the mesh is
// an optimization, the relay and the signed HELLO are the guarantees).
func (v *Validator) waveLoop() {
	defer v.wg.Done()
	ticker := time.NewTicker(v.cfg.WaveEvery)
	defer ticker.Stop()
	waves := 0
	for {
		select {
		case <-v.stop:
			return
		case <-ticker.C:
			waves++
			v.broadcastHello()
			if waves%peerExchangeEveryWaves == 0 {
				v.sendPeerExchange()
			}
			v.maybeCatchUp()
			if v.dedup != nil {
				v.dedup.Forget(v.ch.Height())
			}
		}
	}
}

// broadcastHello puts this node's signed height on the wire, ONE HELLO PER
// CONNECTION (audit PX-2). The signature is domain-separated and covers the
// socket's TWO challenges, this side's followed by the peer's (audit A-2). Each
// half is fixed by the commit-then-reveal handshake before either end may learn
// the other's (tcp.exchangeNonce), so the pair is the socket's own: a captured
// member HELLO replayed on a hint-dialled socket fails the receiver's equality,
// and a member cannot launder ANOTHER member's HELLO through the socket it
// makes this node sign. What it does NOT bind is an identity at the far end: a
// party that controls the byte stream (the relay, or a transparent proxy at a
// dialled address) can carry the genuine handshake through. See
// wire.HelloBinding for the exact boundary. One signature per peer per wave is
// the price; it is a few hundred microseconds of Ed25519 against a 500 ms
// cadence.
//
// The peers iterated are PeerChallenges - every registered connection this
// side may speak on, including a GATED learned dial. The latter is deliberate:
// admission is mutual, so the peer this node dialled needs OUR HELLO to admit
// US, exactly as this node needs ITS HELLO. Sending is not admission; the
// connection still receives no Broadcast until its own HELLO arrives.
func (v *Validator) broadcastHello() {
	height := v.ch.Height()
	for peer, binding := range v.ttp.PeerChallenges() {
		h := &wire.Hello{
			ChainID:   v.g.ChainID,
			Validator: v.pub,
			Height:    height,
			Nonce:     binding,
		}
		hh := helloHash(h)
		h.Sig = crypto.Sign(v.priv, hh[:])
		_ = v.ttp.Send(peer, wire.EncodeHello(h))
	}
}

// helloHash is the HELLO signature's domain-separated hash, defined here (the
// node layer owns the announcement policy; the wire layer only frames it). The
// binding is inside the hash, so a HELLO cannot be moved to another connection
// without invalidating the signature (audit PX-2) and, because the binding
// carries both challenges and the handshake fixes them before either is
// learned, a member cannot transplant a HELLO another member signed on a socket
// the attacker controlled by reordering the exchanges (audit A-2). A party that
// controls the byte stream outright - the relay, a transparent proxy - is the
// documented residual, not what this hash claims to stop.
func helloHash(h *wire.Hello) [32]byte {
	e := types.NewEncoder()
	e.VarBytes([]byte(h.ChainID))
	e.VarBytes(h.Validator)
	e.U64(h.Height)
	e.VarBytes(h.Nonce)
	return crypto.HashParts([]byte("b10coin-hello"), e.Bytes())
}

// committeeMemberAt reports whether pub may participate in this node's
// peer-to-peer traffic: it holds a seat in the committee that judges height,
// OR it held a genesis seat, OR it holds one at our current head.
//
// THE UNION IS FOR THE ROTATION ITSELF, and it is deliberately not a single
// height's set. Admission bounds who may send this node frames, and the
// rotation creates two peers a single-height check would lock out:
//
//   - a validator whose seat ENDED at the boundary is absent from the new
//     epoch's committee, so a strict check refuses its HELLO and it can never
//     reconnect to follow the chain - the very node rotation produces;
//   - a validator whose seat BEGAN after genesis is absent from the genesis
//     set, so a peer still behind the boundary would refuse it;
//   - a peer announcing a height whose deciding state we do not hold yet
//     (ahead of an epoch boundary) cannot be checked at that height at all,
//     and refusing it would refuse the pull that carries us across.
//
// The genesis and head sets cover all three. NOTHING HERE IS A SAFETY
// DECISION: every frame still faces the router's per-height membership check,
// and every block is adopted only through the certificate gate at its own
// height. A peer admitted under the union cannot change this chain's state by
// claiming a seat; it can at most waste bytes, which the transport's
// per-connection admission and the BLOCK_SYNC rate limits bound.
//
// THE PRICE, stated so it is not mistaken for a bug (audit PX-9): genesis is in
// the union UNCONDITIONALLY, so a genesis seat that rotation removed keeps
// admission for the life of the node. It cannot vote (the router's per-height
// membership refuses its frames) and cannot serve a block (the certificate gate
// checks the height's committee), but it can open a connection, send HELLOs and
// BLOCK_SYNC requests, and cost this node bounded work forever. Bounding it
// would need a genesis-seat expiry tied to committed rotation state - the
// admission path deliberately has no chain-state write and no notion of "when
// did this key leave" - so the residual is accepted and documented rather than
// guessed at here. The same union is what lets a rotated-in key and a peer one
// boundary behind talk to this node at all.
func committeeMemberAt(ch *chain.Chain, g *genesis.Genesis, pub []byte, height uint64) bool {
	if genesis.SeatOfPubKey(g.Validators, pub) >= 0 {
		return true
	}
	if ch.IsSeatedAt(height, pub) {
		return true
	}
	if ch.IsSeatedAt(ch.Height(), pub) {
		return true
	}
	// EVER SEATED (audit RT-3). A validator that joined after genesis and
	// later rotated out is in NONE of the sets above once the committee moves
	// on: not genesis, not the committee at its lagging head, not the
	// committee at the peers' head. Without this term its HELLO is refused,
	// the connection is never admitted, its BLOCK_SYNC requests never reach
	// the router, and the process is frozen: its engine is inert and its
	// catch-up is refused, so it can neither follow nor re-announce. That is
	// the state `4972883` recorded as open.
	//
	// THE WIDENING, stated exactly: this term admits any key that has ever
	// held a seat on THIS node's committed chain, forever, including after it
	// unbonds and withdraws. Genesis keys already had that permanence (they
	// are the first term above); the change is that a post-genesis seat now
	// gets the same treatment instead of freezing when it ends. It admits NO
	// key that never held a seat, and it is an authorisation (DoS-budget) gate
	// only: the router still checks the committee at the frame's own height,
	// and the certificate gate still re-tallies every adopted block against
	// the seats of ITS epoch, so a rotated-out key that is admitted here
	// cannot vote, propose or authorise anything (audit RT-7). There is no
	// cheap narrowing to state beside it: this term is the minimum that names
	// a rotated-out member at all, and a time-bounded version would re-freeze
	// that member after a long outage while the genesis keys keep their
	// unbounded permanence. Bounding THOSE is the separate change RT-7
	// describes, not something this set makes cheaper.
	if ch.EverSeated(pub) {
		return true
	}
	return false
}

// observeHello records a peer's attested height, refusing announcements from
// another committee, non-member signatures, and unvouched heights. The only
// decision a hello may influence is WHICH peer to pull from, and adoption
// still runs the certificate gate. The earlier reading - "a stranger inflating
// heights" - was wrong on the code: a non-member is refused HERE, before
// recordHeight, so the only actor who can inflate an entry is a signed
// committee member. The rotation below (C-6) is what handles that member.
//
// Membership is per the height the HELLO announces (M5 rotation), through the
// same committeeMemberAt the transport's admission uses: a rotated-in validator
// becomes a pull target as soon as its epoch is derivable, and a rotated-out
// genesis seat stays one (it still holds history, and it is the peer this node
// may have to follow from). Without the per-height half the new epoch's seats
// could never be selected.
func (v *Validator) observeHello(from transport.PeerID, h *wire.Hello) {
	if h.ChainID != v.g.ChainID {
		return
	}
	// The HELLO must name BOTH challenges of THIS connection (audit PX-2, A-2):
	// the peer's own first, then ours. Without this, `via` would move to
	// whatever connection a replayed member HELLO was pushed down, and that
	// connection would become the sync pull target. On a GATED connection (an
	// accepted socket, or a learned dial) the same equality is also the admission
	// proof the transport ran; on an OPERATOR-CONFIGURED one it is still the
	// anti-replay binding, because fresh per-connection challenges are the only
	// thing a captured HELLO cannot supply - and the SENDER's half is the one a
	// third node will not generate for the replayer. A relay connection has no
	// peer challenge (both nil), and its HELLOs must carry an empty binding -
	// which they do, because this node signs them with the empty binding
	// PeerChallenges reports for the relay. That empty binding is the A-3
	// residual, and recordHeight's high-water mark is what keeps it from being
	// a way DOWN.
	ours, theirs, ok := v.ttp.ConnNonces(from)
	if !ok {
		return
	}
	if !bytes.Equal(h.Nonce, wire.HelloBinding(theirs, ours)) {
		// A binding of the OLD one-challenge width is a peer on the other side of
		// the A-2 change; the transport owns that diagnosis and says it once per
		// connection (audit N-3). This path is the only one that sees the refusal
		// on an ADMITTED connection (an operator-configured dial), where
		// admission happened at install and there is no gate counter to notice.
		v.ttp.NoteBindingVintage(from, len(h.Nonce))
		return
	}
	if bytes.Equal(h.Validator, v.pub) {
		return // our own HELLO: already in the table, and not a peer's proof
	}
	if !committeeMemberAt(v.ch, v.g, h.Validator, h.Height) {
		return
	}
	hh := helloHash(h)
	if !crypto.Verify(h.Validator, hh[:], h.Sig) {
		return
	}
	// A verified HELLO on this connection also proves any LEARNED address this
	// connection belongs to: it has a real member behind it, so its maintainer
	// must never be retired by the hint eviction clock (audit PX-1).
	v.markHintProven(from, h.Validator)
	// Keyed on the signed member identity, with the transport name kept only
	// as the address a pull for this member is sent to (round 7, F1/F2).
	v.recordHeight(string(h.Validator), from, h.Height)
}

// beginWave advances the catch-up wave counter. Every wave boundary moves the
// window in which a peer's announcement expires, a demotion lapses, and a
// learned address that has never completed a handshake is retired (audit
// PX-1: the wave clock is the eviction clock).
func (v *Validator) beginWave() {
	v.peerHMu.Lock()
	v.wave++
	wave := v.wave
	v.peerHMu.Unlock()
	v.expireUnprovenHints(wave)
}

// recordHeight keeps a member's HIGHEST attestation (audit C-6, A-3) under its
// signed member key (who), and remembers the transport name (via) the HELLO
// arrived on as the address a pull for that member goes to. Because who is the
// authenticated validator key, one member can only ever own one entry however
// many transport names it replays a HELLO under, so the table is bounded by
// the committee's size - a churning member cannot grow it (round 7, F2). It
// also prunes entries whose announcement has expired, so the live table tracks
// the members actually heard from rather than every member ever heard.
//
// THE HEIGHT IS A HIGH-WATER MARK (audit A-3). A relay link has no per-socket
// challenge for either end (PeerChallenges returns the empty binding there), so
// any stranger on the relay - or any token holder - can replay a member's OLD
// signed HELLO. The signature makes the height a value that member once said;
// it does not make it current. Overwriting let a replayed low-height HELLO drag
// the entry down to (or below) the lagging node's own head, tallestPeer then
// selected nobody, and the node never pulled: the same family as H-1's frozen
// validator, reached from the other direction. A high-water mark means a replay
// can only keep saying what the member already said; it cannot lower the entry.
//
// WHY ONE-WAY IS SAFE. recordHeight is reachable only AFTER observeHello's
// membership and signature checks, so only a seated key can write at all, and
// only with a height IT signed. A lying member could already announce a
// colossal height before this change; the entry stays a CLAIM, and two existing
// protections bound it: tallestPeer caps every member at one window above the
// higher of our head and what a pull from that member ever reached, and a pull
// that substantiates nothing demotes that member for peerDemoteWaves. Replaying
// a high HELLO cannot clear a demotion (only a successful pull does), so a
// one-way height cannot capture the catch-up source. The `proven` flag H-1
// removed was write-only; the cap and the demotion are what actually bound a
// liar.
//
// WHAT IT DOES NOT CLOSE, stated exactly: a replay can still refresh `seen`
// (keeping a member selectable within peerHeightTTL) and can still move `via`
// to the relay for a member whose FRESH HELLO it replays, because over the relay
// the binding is empty for everyone. It can no longer lower the height, and a
// STALE (lower) HELLO does not move `via` either. Freshness over a shared link
// cannot be had from a challenge both the member and the replayer hold; the
// relay would have to demultiplex per-member handshakes, which is the parsing
// the relay must never do (PX-3).
func (v *Validator) recordHeight(who string, via transport.PeerID, height uint64) {
	v.peerHMu.Lock()
	defer v.peerHMu.Unlock()
	for id, st := range v.peerH {
		if st.seen+peerHeightTTL < v.wave {
			delete(v.peerH, id)
		}
	}
	st := v.peerH[who]
	if st == nil {
		st = &peerAttestation{height: height, via: via, paths: make(map[transport.PeerID]*peerPath)}
		v.peerH[who] = st
	} else if height >= st.height {
		st.height = height
		st.via = via
	}
	// A stale replay refreshes only the liveness clock: the member (or someone
	// holding its old frame) is present, but it cannot lower the height or move
	// the pull target away from a fresher attestation. The entry still expires
	// peerHeightTTL waves after the LAST frame, replay or not.
	st.seen = v.wave
	// Every socket this member is heard on is a path a pull may take; the
	// socket's own demotion clock survives the refresh, so a replayed HELLO on
	// a socket that just answered nothing does not put it back in rotation.
	for id, p := range st.paths {
		if p.seen+peerHeightTTL < v.wave {
			delete(st.paths, id)
		}
	}
	p := st.paths[via]
	if p == nil {
		p = &peerPath{}
		st.paths[via] = p
	}
	p.seen = v.wave
}

// peerWindow is the selection cap's unit: one response window, read off the
// syncer so the cap tracks the bound the pull actually uses.
func (v *Validator) peerWindow() uint64 {
	if v.sy != nil && v.sy.MaxBlocksPerResponse > 0 {
		return v.sy.MaxBlocksPerResponse
	}
	return consensus.DefaultMaxBlocksPerResponse
}

// tallestPeer returns the tallest MEMBER whose attestation is still usable:
// not expired, not demoted, and capped by what that member has ever
// substantiated (audit C-6). It returns the member's signed key (who), the
// transport name its HELLO arrived on (via, where the pull is sent), and the
// height it is trusted up to. Selection is deterministic: ties break on the
// lexicographically smaller key, never on map iteration order. A member is
// worth one window above the higher of our own head and what a pull from it
// ever reached - enough to try, never enough to dwarf a member that has served
// real blocks. The window is RELATIVE: anchored at zero (or at a high-water
// mark our head has since passed), it falls at or below our head and the node
// never pulls again - a validator behind by any amount past the first window
// froze for good, restart included (test run 2026-10-30, H-1). Because the key
// is the member identity, demoting one member cannot skip the honest members
// sharing its relay name (round 7, F1).
func (v *Validator) tallestPeer() (who string, via transport.PeerID, h uint64) {
	v.peerHMu.Lock()
	defer v.peerHMu.Unlock()
	win := v.peerWindow()
	mine := v.ch.Height()
	for id, st := range v.peerH {
		if st.seen+peerHeightTTL < v.wave {
			continue // not refreshed within a few waves: expired
		}
		path := v.pathForLocked(st)
		if path == "" {
			continue // every socket this member is heard on is sitting out a demotion
		}
		ch := st.height
		base := st.substantiated
		if base < mine {
			base = mine
		}
		if ch > base+win {
			ch = base + win
		}
		if ch > h || (ch == h && (who == "" || id < who)) {
			who, via, h = id, path, ch
		}
	}
	return who, via, h
}

// pathForLocked picks the socket a pull for this member goes down: the one its
// freshest attestation arrived on when that socket is not demoted, otherwise
// the lexicographically first fresh socket that is not. The caller holds
// peerHMu. "" means no socket is available.
func (v *Validator) pathForLocked(st *peerAttestation) transport.PeerID {
	eligible := func(id transport.PeerID) bool {
		p := st.paths[id]
		return p != nil && p.seen+peerHeightTTL >= v.wave && p.demoted <= v.wave
	}
	if eligible(st.via) {
		return st.via
	}
	var best transport.PeerID
	for id := range st.paths {
		if eligible(id) && (best == "" || id < best) {
			best = id
		}
	}
	return best
}

// demotePeer skips a member for a few waves after a pull from it failed to
// substantiate its announcement. It records how far that pull actually
// reached, but ONLY as a high-water update: substantiated is documented as the
// highest height a pull from this member ever reached, and a transient failure
// must not drop the selection cap it earned (round 7, F3). A member that once
// served 100 and then blips keeps a cap of at least 100; the demotion, not a
// lowered cap, is what rotates it away meanwhile.
func (v *Validator) demotePeer(who string, via transport.PeerID, reached uint64) {
	v.peerHMu.Lock()
	defer v.peerHMu.Unlock()
	st := v.peerH[who]
	if st == nil {
		return
	}
	// The SOCKET sits out, not the member (audit A-2): the pull that proved
	// nothing went down this one path, and the member's other sockets - its
	// own dial, the relay - are still the honest ways to reach it.
	if p := st.paths[via]; p != nil {
		p.demoted = v.wave + peerDemoteWaves
	}
	if reached > st.substantiated {
		st.substantiated = reached
	}
}

// substantiatePeer records a pull that reached the member's attested height and
// clears any demotion: a member that served what it claimed is trusted again.
// substantiated is the high-water mark, never lowered.
func (v *Validator) substantiatePeer(who string, via transport.PeerID, reached uint64) {
	v.peerHMu.Lock()
	defer v.peerHMu.Unlock()
	st := v.peerH[who]
	if st == nil {
		return
	}
	if reached > st.substantiated {
		st.substantiated = reached
	}
	if p := st.paths[via]; p != nil {
		p.demoted = 0
	}
}

// maybeCatchUp pulls from the tallest attested peer when it stands above our
// head, and - the load-bearing half - rebuilds the driver over the adopted
// head, because the engine still judges the pre-pull height and would park
// there forever once the committee moved on (see this file's rules).
//
// A pull that substantiates nothing while the member stands above us - silence,
// a refused window, a transport error, or no block adopted at all - DEMOTES
// that MEMBER for a few waves (audit C-6, round 7 F1): keyed on the signed
// identity, so a member announcing an unserveable height cannot make every
// wave wait on it while truthful peers - including others behind the same
// relay name - are passed over. A pull that reaches the attested height
// substantiates and clears the demotion, so a merely slow member is not
// distrusted forever. The demotion is the MEMBER's, and it is a judgement about
// the ANSWER: a pull that adopted blocks substantiates the member even when
// this node's own driver could not be rebuilt over the new head (audit B-1).
func (v *Validator) maybeCatchUp() {
	v.beginWave()
	who, via, peerH := v.tallestPeer()
	mine := v.ch.Height()
	if who == "" || peerH <= mine {
		return
	}
	before := mine
	// The pull goes to the transport name the member's HELLO arrived on, and
	// it will accept an answer ONLY from that member's signed key: on a relay
	// the name is shared, so the expectation is the identity (round 7, F1).
	v.sy.Peer = via
	v.sy.Expect = ed25519.PublicKey(who)
	pull := v.pull
	if pull == nil {
		pull = v.sy.PullAndAdopt
	}
	err := pull(before + 1)
	after := v.ch.Height()
	if after > before {
		// The blocks are IN, so the adoption is counted whether or not this
		// node can re-enter consensus over them: `adopted` is the observable
		// that the chain moved by a pull (see its field comment), and it was
		// wrong to fold the local rejoin into the same number.
		v.adopted.Add(after - before)
		v.mu.Lock()
		v.prunedPullLogged = false
		v.mu.Unlock()
		if rerr := v.rebuildDriver(); rerr != nil {
			// A rebuild that fails AFTER a successful adoption is THIS node's
			// failure to rejoin, not the peer's failure to serve (audit B-1).
			// The peer's answer passed the certificate gate and was appended;
			// demoting it here accused the one member that had just helped, and
			// did so on every later wave, until the reason the rebuild was
			// refused cleared. The refused rebuild is the fact worth keeping,
			// and a later wave retries it (the next pull re-enters this
			// branch); NewDriver no longer refuses a rotated-out post-genesis
			// key, so the case this branch used to hit is gone.
			//
			// LOG ONCE PER EPISODE (audit N-8): without this line the node kept
			// a stale engine ticking silently, emitting nil prevotes for the old
			// height and never saying why. The condition is retried every wave,
			// so the line is latched and cleared by the next successful rebuild.
			v.mu.Lock()
			first := !v.rebuildFailLogged
			v.rebuildFailLogged = true
			v.mu.Unlock()
			if first {
				log.Printf("b10coin: adopted height %d but could not rebuild the consensus driver over it (the stale engine keeps judging height %d until a later wave retries): %v",
					after, before, rerr)
			}
			return
		}
	}
	if err != nil || (after < peerH && after == before) {
		// A PRUNED RANGE IS NOT A TRANSIENT FAILURE. When this node is below a
		// peer's horizon the blocks it needs were deleted on purpose, on every
		// seat that pruned that far: retrying, demoting and re-asking cannot
		// produce them, and the failure otherwise looks exactly like a network
		// stall - the node sits at its checkpoint height and never votes while
		// the refusal is logged only by the peer (bug 2026-12-06). Say it once,
		// on the node that is stuck, with the only action that works.
		// The peer may refuse in words ("pruned history") or simply not answer;
		// either way the shape is the same and this node can see it locally: a
		// taller peer exists and the pull gained nothing. A node with a
		// checkpoint base is the one that can be stranded by pruning, but a
		// node at genesis is equally stuck once the committee has pruned -
		// both must say so rather than sit silent.
		if after == before {
			v.mu.Lock()
			first := !v.prunedPullLogged
			v.prunedPullLogged = true
			v.mu.Unlock()
			if first {
				log.Printf("b10coin: this node cannot catch up from %s: it is at height %d (its history starts at %d) and the peer is taller, so if the committee pruned past this checkpoint the blocks in between no longer exist and retrying CANNOT fix it - restore this seat from the NEWEST checkpoint any seat holds, taken after the committee is stopped: %v",
					shortKey(who), before, v.ch.Base(), err)
			}
			v.demotePeer(who, via, after)
			return
		}
		// Demote this member's PATH, not the transport name and not the whole
		// member: an honest member behind the same relay must not be penalised
		// for this one's failure (F1), and this member's other sockets must
		// not be penalised for this socket's silence (audit A-2).
		v.demotePeer(who, via, after)
		return
	}
	v.substantiatePeer(who, via, after)
}

// enqueueSync hands a BLOCK_SYNC request to the async server (installed as
// MessageRouter.AsyncServe). It NEVER blocks: the queue is bounded, and a full
// queue drops the request (the asker reads silence and retries on a later
// wave) rather than stalling the transport's dispatch goroutine. A drop is
// LOGGED as well as counted (round 7, F4): SyncRequestsDropped is the
// operator's checkable bound, and a bound a reader cannot see is not a
// documented bound.
func (v *Validator) enqueueSync(m transport.Message) {
	if v.closing.Load() {
		return
	}
	select {
	case v.syncQ <- m:
	default:
		n := v.syncDropped.Add(1)
		log.Printf("b10coin: BLOCK_SYNC request from %q dropped: the serving queue is full (%d dropped so far)", m.From, n)
	}
}

// syncWorker serves BLOCK_SYNC requests off the transport's dispatch
// goroutine. It touches only the syncer and the chain, both of which are
// guarded independently of the driver mutex, so serving cannot re-enter the
// engine. The served-request counter is incremented HERE, after Handle
// answered, never at handoff (round 7, F4).
func (v *Validator) syncWorker() {
	defer v.syncWG.Done()
	for {
		select {
		case <-v.stop:
			return
		case m := <-v.syncQ:
			if frame, ok := v.sy.Handle(m.Data); ok {
				v.rt.NoteServed()
				if v.rt.SendReply != nil {
					_ = v.rt.SendReply(m.From, frame)
				}
			}
		}
	}
}

// shortKey is the first eight hex characters of an ed25519 key's text form,
// which is how every other log line names a member.
func shortKey(k string) string {
	if len(k) <= 8 {
		return k
	}
	return k[:8]
}

// PullRefusedByPrune reports whether the last failed pull (or the current
// episode of failures) was refused because this node sits below a peer's
// pruning horizon. It is what the restore drill's control asserts on: the
// node must name its own dead end, not leave it to the peer's log.
func (v *Validator) PullRefusedByPrune() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.prunedPullLogged
}

// SyncRequestsDropped counts BLOCK_SYNC requests shed by the bounded async
// queue. A nonzero count is the observable that the serving bound bit.
func (v *Validator) SyncRequestsDropped() uint64 { return v.syncDropped.Load() }

// maybePrune is the driver's HistoryPruner hook (M7). It runs on the
// transport's dispatch goroutine, under the transport's dispatch lock, so it
// MUST NOT take any other lock (see pruneWake): it only signals the prune
// goroutine. The prune's outcome is recorded there, and a refusal is recorded,
// never fatal: a node that cannot produce a checkpoint for its horizon keeps
// its history and keeps producing blocks, and pruneErr is how an operator (or
// a test) learns why the directory is not shrinking.
func (v *Validator) maybePrune(ch *chain.Chain) {
	if v.pruner == nil {
		return
	}
	select {
	case v.pruneWake <- struct{}{}:
	default: // a prune is already pending; one wake is enough
	}
}

// pruneLoop runs the prune work off the dispatch goroutine. Every commit that
// asks for a prune leaves one token at most, so a fast chain cannot queue
// unbounded work here; a prune that takes longer than the next commit simply
// runs again when the next token is left.
func (v *Validator) pruneLoop() {
	defer v.wg.Done()
	for {
		select {
		case <-v.stop:
			return
		case <-v.pruneWake:
			v.runPrune()
		}
	}
}

// runPrune performs one prune attempt and records its outcome under v.mu. It is
// the body maybePrune used to run inline, moved here so it never executes under
// the transport's dispatch lock.
func (v *Validator) runPrune() {
	if v.pruner == nil {
		return
	}
	if _, err := v.pruner.MaybePrune(v.ch); err != nil {
		v.mu.Lock()
		v.pruneErr = err
		v.mu.Unlock()
		if v.cfg.PruneLog != nil {
			v.cfg.PruneLog("prune: %v", err)
		}
		return
	}
	v.mu.Lock()
	v.pruneErr = nil
	v.mu.Unlock()
}

// PruneError reports the last prune refusal, or nil. It exists for the
// acceptance run and the tests: a node asked to prune that still holds
// everything must be able to say why.
func (v *Validator) PruneError() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.pruneErr
}

// Pruner exposes the configured pruner (nil when history is unbounded) so a
// caller can read its Retain without reaching into unexported state.
func (v *Validator) Pruner() *consensus.Pruner { return v.pruner }

// rebuildDriver replaces the driver with one judging the chain's CURRENT head.
// The old engine's volatile round state is discarded the way a restart's is;
// its persisted locks (if any) are per-height and restored by the fresh
// engine automatically when they still matter.
func (v *Validator) rebuildDriver() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	d, err := consensus.NewDriver(v.cfgC, v.ch, v.priv, v.drvTP, v.pool)
	if err != nil {
		return err
	}
	d.CommitWitness = v.sy.RecordCommit
	if v.pruner != nil {
		d.HistoryPruner = v.maybePrune
	}
	v.drv = d
	// Re-arm the N-8 notice: this failure episode is over, so a future one is
	// reported again. mu is held by this method's caller-visible contract.
	v.rebuildFailLogged = false
	return nil
}

// Close stops the loops, closes the transport and the chain, and is
// idempotent.
func (v *Validator) Close() error {
	// The ORDER is the safety story: the closing flag goes up first (under
	// mu, so the one dispatch already in flight finishes before the flag is
	// set); the wave loop is waited out - a catch-up pull in flight runs to
	// its own deadline and its appends land BEFORE the chain closes - then
	// the async sync workers (a request being served finishes its own chain
	// reads), the transport's sockets die (and the reader goroutines with
	// them), and only then does the chain close, with no dispatch left that
	// could still write.
	v.mu.Lock()
	v.closing.Store(true)
	v.mu.Unlock()
	v.stopOnce.Do(func() { close(v.stop) })
	v.wg.Wait()
	v.syncWG.Wait()
	_ = v.ttp.Close()
	if v.closed.Swap(true) {
		return nil
	}
	return v.ch.Close()
}
