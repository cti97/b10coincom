// Command b10coin-relay is the public forwarder of the M4 network: one cheap
// VPS process that every home validator dials OUTBOUND to, so no validator
// needs a port forward - and, under CGNAT, could not have one.
//
// It forwards length-prefixed frames between every connected validator and
// does nothing else. It does not know what a vote is. That is the design, and
// the safety case for the whole topology: because every consensus message is
// signed with the sender's Ed25519 key, a malicious relay can censor or delay
// but cannot forge a vote or a proposal - safety is never at risk from the
// relay, only liveness is. THAT TRADE HOLDS ONLY FOR COMMITTEES OF HELD KEYS
// (--genesis + --key): the development fixture committee derives every
// member's private key from public seeds, so with it the claim is vacuous -
// anyone can sign as any seat, no relay required - and a fixture committee
// must never meet a relay reachable beyond the operator's own machines. If
// the relay ever "understood" the traffic it would become a place where
// consensus could be wrongly interpreted, so it is kept exactly as smart as a
// length prefix.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cti97/b10coincom/internal/relay"
	"github.com/cti97/b10coincom/internal/wire"
)

const helpText = `b10coin-relay — the forwarder validators dial outbound to

Usage:
  b10coin-relay [--addr ADDR] [--max-frame-bytes N] [--max-conns N]
                [--max-conns-per-ip N] [--write-queue-bytes N]
                [--write-queue-frames N]
                [--write-timeout SECONDS] [--read-timeout SECONDS]
                [--keepalive SECONDS] [--access-token-file PATH]
                [--access-timeout SECONDS] [--external-allowlist]
                [--publish-addr ADDR] [--publish-dir DIR]
  b10coin-relay --help

Every validator connects OUTBOUND to this relay (inbound to a home machine
is blocked by NAT/firewall, and CGNAT has no public IP to forward to at all;
outbound is almost never blocked). The relay keeps a registry of connected
peers and forwards every frame it receives to every OTHER peer. That is all
it does: it reads a frame's length, forwards the bytes, and parses nothing
beyond that length.

THE TRUST TRADE — read before running one

  Every consensus message is signed with the sender's Ed25519 key. A
  malicious relay can therefore censor or delay frames, but it cannot forge
  a vote or a proposal: consensus safety never depends on the relay, only
  liveness does (a relay that partitions the validator set stalls consensus).
  For a testnet this is an acceptable trade. If it ever stops being one, the
  design's mitigations are multiple relays and direct connections - never a
  smarter relay.

  THAT TRADE HOLDS ONLY FOR COMMITTEES OF HELD KEYS: validators started with
  --genesis (a shared committee file listing the members' public keys) and
  --key (b10coin keygen). The development fixture committee
  (--validators/--index) derives every member's private key from public
  seeds inside the source, so with it anyone can sign as ANY validator - and
  no property of the relay matters, because forging needs no relay at all.
  Never point the fixture committee at a relay reachable beyond your own
  machines.

  Because the relay authenticates nothing, it must bind everything a
  stranger controls - with STRUCTURAL bounds only (byte budgets, socket
  deadlines, endpoint counts; it parses the frame length and nothing beyond
  it): frame size (--max-frame-bytes, refused before allocation), connection
  count in total (--max-conns) and per source PREFIX (--max-conns-per-ip,
  IPv6 /64 or IPv4 /24, so one routed prefix cannot rotate addresses past
  it), the per-connection write queue in PAYLOAD BYTES (--write-queue-bytes)
  and in FRAMES (--write-queue-frames, because a byte budget cannot bound the
  queue's per-frame entry memory when the smallest frame is a single byte),
  with each sender source GROUP held to its capacity-relative fair share of a
  receiver's queue (the budget divided among the sender groups contending for
  it: one uncontended sender may use the whole queue, while two connections
  from one host share one account and cannot split a receiver's budget),
  and, inside that same budget, a SIZE reservation: the last 64 KiB of every
  queue is reserved for frames of at most 4 KiB, and the writer sends those
  first. The fair share is per sender and cannot separate a peer's 160 KiB
  BLOCK_SYNC response from the same peer's 150-byte vote; frame size can, and
  it is a length the relay already reads. Bulk is therefore capped at
  --write-queue-bytes minus 64 KiB while a consensus-sized frame still uses the
  whole budget - a sub-limit on bulk, never extra capacity, so the memory
  bound below is unchanged, and a frame cannot reach the reserved room without
  carrying fewer bytes. 64 KiB at a node's 512 KiB/s relay read budget is
  125 ms, inside the 200 ms base round timeout. The residual is one bulk frame
  already in the writer's hand when a vote arrives.
  The other two bounds are socket deadlines (--read-timeout, --write-timeout).
  A frame over
  the bound ends its connection; a dial past either connection bound is
  closed at accept. (Zero or negative for any knob selects its default.)

HOW MUCH AND HOW LONG A STRANGER MAY PIN (derivable; nothing is parsed to
enforce any of it)

  --read-timeout (default 120) is a per-frame read deadline: armed before
  each frame's 4-byte header and refreshed at every completed frame, so a
  peer that is actively sending is never cut off. When it expires - a
  connection that delivered no complete frame for the whole period - the
  connection is closed and its registry slot released the same instant. The
  peer's outbound backoff redials it.

  --write-timeout (default 30) is a per-connection write deadline, anchored
  to the instant that connection's write queue became NON-EMPTY: the queue
  must drain back to empty inside it. A frame that cannot be written, or a
  queue still non-empty when the bound passes, closes the connection the same
  way and releases the bytes and entry ring queued behind the writer. This is
  the timer that keeps a sink from pinning its queue forever, WHATEVER
  keepalive frames it keeps sending - keepalives refresh only the READ
  deadline - and it is anchored to the queue's age rather than re-armed per
  frame, because a sink that accepts a trickle of every frame would make each
  write "succeed" while the backlog never cleared (both halves are N-2). A
  peer that drains as it goes empties its queue constantly and is never cut
  off.

  --keepalive (default 15) is the TCP keepalive probe period: a HALF-OPEN
  connection (a peer that vanished without closing, e.g. a power cut) is
  reaped by the kernel after unanswered probes - minutes, by the OS's count.

  THE MEMORY ARITHMETIC, derived rather than asserted. One connection can
  hold, at one instant, at most: its write-queue PAYLOAD budget
  (--write-queue-bytes); its write-queue ENTRY RING, at most
  --write-queue-frames entries of 32 bytes each (the per-frame cost a byte
  budget cannot bound, since the smallest legal frame is one byte); the one
  frame in its writer's hand (<= --max-frame-bytes); and the one frame in its
  reader's hand (<= --max-frame-bytes). The aggregate is therefore:

      max-conns x (write-queue-bytes
                   + write-queue-frames x 32
                   + 2 x max-frame-bytes)

  At the defaults: 32 x (2 MiB + 4096 x 32 B + 2 x 1.0625 MiB) = 32 x 4.25
  MiB = 136 MiB. (Two earlier claims in this space were wrong: the first omitted
  the write-queue factor - 256 conns could each queue 64 FRAMES x 1 MiB =
  16 GiB aggregate, not the 256 MiB documented; the second omitted the
  per-frame ENTRY cost, so a 2 MiB byte budget admitted ~2 million one-byte
  entries and 8 connections from one source IP measured ~231.6 MiB against a
  128 MiB claim. This derivation has all three terms, and relay.Options.
  MaxPinnedBytes computes exactly it.) Slots are additionally bounded per
  source PREFIX by --max-conns-per-ip (default 8), so one host - or one
  routed prefix - cannot hold the registry.

  THE PER-PREFIX CAP IS THE ONE THAT CATCHES HONEST COMMITTEES. A Docker
  bridge, a LAN and one home NAT each put every validator behind ONE IPv4 /24,
  so a committee of more than 8 on one prefix has its extra dials closed at
  accept - and because the cap is applied at accept, BEFORE the access-token
  gate is announced, those nodes log an EOF during the relay handshake and
  retry with backoff. They do not stall the chain: the validators that did
  connect still commit (8 of 10 in the 2026-11-06 run), so the symptom is a
  committee smaller than it should be. Raise --max-conns-per-ip above the
  number of validators behind that prefix (16 for ten on one bridge), or give
  each validator its own prefix. The default is deliberately NOT raised: it is
  the number of registry slots one host may hold, and the memory derivation
  above is per-slot.

  --access-token-file (default unset) enables the relay's own access control
  (audit N-8, PX-3, D-1). When set, the file's bytes (a trailing newline is
  trimmed) are the PRE-SHARED TOKEN, and at least 16 bytes are required: a
  shorter one is brute-forced by dialling it (one byte falls in 256 attempts),
  so a relay that would advertise a gate it cannot defend refuses to start
  instead. The exchange is four fixed-width frames and no decoding anywhere:
  the relay writes the gate greeting as a connection's first frame, then a
  fresh random challenge; the connection answers with HMAC-SHA-256(token,
  challenge) or is closed and counted unauthorized; on a match the relay sends
  HMAC-SHA-256(token, challenge || answer). The token itself is never sent: a
  token-less relay that forwards the answer forwards a MAC, and the answer is
  bound to a fresh per-connection challenge, so a recorded exchange cannot be
  replayed. The final confirmation is what lets a node tell a relay that holds
  the token from a stranger on a token-less relay looping public frames; a
  relay that never gated cannot produce it (audit D-1). A node that does not
  see the greeting refuses to answer at all, so a relay started WITHOUT
  --access-token-file cannot be handed a proof. The relay hashes bytes it is
  handed and compares them in constant time - it still decodes nothing, so
  this is not a second implementation of any wire semantics. This is the
  defence that works where an IP allowlist cannot (home validators behind
  CGNAT, rotating outbound addresses): the token is a secret both ends hold,
  not an address. The proof is consumed, never forwarded, and an unauthenticated
  connection is never registered, so it receives nothing. The relay proves
  POSSESSION of the token, not an identity: an active proxy to a genuine gated
  relay holding the same token can still interpose. The token still travels in
  PLAINTEXT over TCP and is not expired, so run it over a trusted path such as
  a VPN, and treat its disclosure as a connection someone else can make. With
  no token the relay sends no greeting and behaves exactly as before.

  --access-timeout (default 5) is how long an accepted connection may take to
  answer the gate challenge before it is closed and its slot released (audit
  N-7). An honest client answers immediately; a socket silent for this long is
  a scanner. It is also the bound the deploy recipe quotes for a dial that
  answers nothing, so the two cannot disagree.

  --publish-addr (empty = OFF) starts the snapshot endpoint: seats POST the
  public chain.json here instead of one machine SSHing into the website
  directory, so the page keeps updating whichever seat is running. It needs
  --access-token-file (the same token the seats already hold) and --publish-dir,
  and refuses to start without either: an unauthenticated endpoint that writes
  a served file is a defacement primitive. A snapshot whose height is BELOW the
  published one is ignored, so a seat that is replaying cannot roll the page
  back. --publish-dir must be listed in the unit's ReadWritePaths, since
  ProtectSystem=strict leaves it read-only otherwise.

  --external-allowlist acknowledges that this relay listens on a WILDCARD
  address with NO access token because something outside this process already
  restricts who can reach the port: a cloud security group, a ufw allowlist,
  or the shipped systemd unit's IPAddressDeny=any / IPAddressAllow= lines
  (audit S-16). Without it, a wildcard --addr with no token is REFUSED before
  a listener exists: an unauthenticated relay on a public port is a flood
  target, and the shipped default must not be able to open by accident. A
  SPECIFIC --addr (e.g. 127.0.0.1:7001) needs no acknowledgement, and a token
  makes it unnecessary; the acknowledgement is a statement about the network,
  not a second credential.

Operation: run one instance per validator star, behind the VPS firewall
allowlisting the validator IPs where that is practical - and with
--access-token-file as the in-process layer for the cases where it is not.
The relay itself is too dumb to have an address policy, which is the point.
Validators reconnect to it with exponential backoff if it restarts.
Bandwidth is kilobytes per second.

Observability: the relay logs a stats line every 60 seconds and on SIGUSR1
(Unix; on Windows the timer alone), because "no error and no output" is also
what a relay silently dropping frames looks like (audit N-9). The line
reports conns, handshaking, live, forwarded, dropped, refused and unauthorized
counts; a rising dropped or refused is the signal to read, not a healthy
silence.

  THE THREE CONNECTION NUMBERS ARE NOT THE SAME NUMBER, and reading one as
  another is how the 2026-11-15 incident was misdiagnosed for two days. conns
  is the REGISTRY's length - connections the relay believes it has, which is
  what forwarding uses. handshaking is accepted sockets still presenting their
  access token, which the caps count but the registry does not. live is
  accepted minus closed: the sockets this process has NOT closed, which is the
  only one of the three that comes from the socket lifecycle. conns+handshaking
  must equal live; when it does not, or when a registered connection has been
  silent past twice --read-timeout (its reader's own deadline should have
  ended it), the relay prints "CONNECTION BOOKKEEPING DISAGREES: ..." right
  after the stats line, naming which way the books are off. A conns with no live
  beside it is a claim, not an observation.
`

// defaultStatsInterval is how often the relay writes its counters line while
// running (audit N-9). SIGUSR1 writes one on demand as well, which is the
// operator's "what is it doing right now?" without waiting out the timer.
const defaultStatsInterval = 60 * time.Second

// relayStatsLine renders one Stats reading as the single line both the timer
// and the signal path print. It is a function so the test pins the exact
// fields - Dropped and RefusedConns are the counters that reveal the relay
// censoring (N-2's history), and a line that omits them is worse than silence.
//
// The first three fields are the ones the 2026-11-15 incident needed and did
// not have. `conns` alone is a DESIRED-state number: it is the registry's
// length, and it cannot contradict itself. `live` is the OBSERVED one -
// accepted minus closed, the sockets this process has not closed - and
// `handshaking` is the accepted sockets that are not registered yet. The line
// the operator read said `conns=3` on a host with no established socket; a
// `live=0` beside it would have ended the misdiagnosis in one glance, and the
// ConnBookkeepingIssue warning below says it in words when the two disagree.
//
// dropped is split by the bound that refused the frame (share, bytes, frames,
// the N-1 reservation) and by the two teardown paths that abandon frames
// already queued: dropped_on_close (the link ended) and dropped_reap (the write
// deadline ended it because the receiver stopped draining). A single dropped
// number said a frame was lost but not why; these say which bound or path did
// it. dropped_on_close was the 2026-11-15 silence: those frames were counted
// forwarded at enqueue and discarded at teardown; dropped_reap is the live
// stall's own path (a peer's queue sat at 60-66 KB against a 30 s timeout in
// 572 of 1,019 samples), and it must be countable for exactly the same reason.
func relayStatsLine(s relay.Stats) string {
	return fmt.Sprintf("b10coin-relay stats: conns=%d handshaking=%d live=%d forwarded=%d dropped=%d dropped_share=%d dropped_bytes=%d dropped_frames=%d dropped_lane=%d dropped_other=%d dropped_on_close=%d dropped_reap=%d refused=%d unauthorized=%d",
		s.Conns, s.Handshaking, s.Live, s.Forwarded, s.Dropped,
		s.DroppedShare, s.DroppedBytes, s.DroppedFrames, s.DroppedLane, s.DroppedOther, s.DroppedOnClose, s.DroppedReap,
		s.RefusedConns, s.Unauthorized)
}

// logStats writes one counters line every interval and one for every value on
// sig, until ctx is cancelled - and, when the relay's own books disagree, one
// warning line after it. It never touches the relay's hot path: the check is
// two counter reads and one comparison, and it only costs more than that when
// it has already found a disagreement.
func logStats(ctx context.Context, sig <-chan os.Signal, r *relay.Relay, w io.Writer, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	emit := func() {
		st := r.Stats()
		fmt.Fprintln(w, relayStatsLine(st))
		if msg, bad := r.ConnBookkeepingIssue(); bad {
			// The one line this relay can print that contradicts its own
			// counters. `conns` on its own cannot: it is the registry
			// reporting on itself. This compares the registry with the
			// socket lifecycle and with observed traffic, so it is the line
			// that would have named the 2026-11-15 incident instead of
			// leaving an operator to reconcile `conns=3` with `ss` showing
			// nothing.
			fmt.Fprintf(w, "b10coin-relay: CONNECTION BOOKKEEPING DISAGREES: %s\n", msg)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			emit()
		case <-sig:
			emit()
		}
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the whole command: parse the flags onto relay.Options, listen, and
// exit by CODE rather than by os.Exit so tests can call it. The two exit
// codes beyond zero: 1 for a listen failure, 2 for a bad invocation.
func run(args []string, stdout, stderr io.Writer) int {
	addr, opts, err := parseArgs(args, stderr)
	if errors.Is(err, errHelp) {
		fmt.Fprint(stdout, helpText)
		return 0
	}
	if err != nil {
		// parseArgs has already printed the problem and the usage.
		return 2
	}

	r := relay.New(opts)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The publish endpoint is optional, but a MISCONFIGURED one is a startup
	// failure rather than a surprise later: an endpoint that writes a served
	// file without a token, or with nowhere to write, must never come up.
	if opts.PublishAddr != "" {
		if err := validatePublish(opts.PublishDir, opts.AccessToken); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
	}

	if err := r.Listen(addr); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout,
		"b10coin-relay forwarding on %s (max frame %d, max conns %d (%d per prefix), queue %d bytes / %d frames, read timeout %s, write timeout %s, keepalive %s, access token %s)\n",
		r.Addr(), opts.MaxFrameBytes, opts.MaxConns, opts.MaxConnsPerIP, opts.WriteQueueBytes, opts.WriteQueueFrames, opts.ReadTimeout, opts.WriteTimeout, opts.KeepAlive,
		accessTokenMode(opts.AccessToken))

	if opts.PublishAddr != "" {
		go func() {
			// A dead publish listener costs the site its freshness, not the
			// chain its relay: say so and keep forwarding.
			if err := servePublish(opts.PublishAddr, opts.PublishDir, opts.AccessToken); err != nil {
				log.Printf("publish endpoint stopped: %v", err)
			}
		}()
	}

	// The stats line on a timer and on SIGUSR1 (audit N-9). "No error and no
	// output" is also what a relay quietly dropping frames looks like, so
	// silence is not the healthy signal the older README claimed it was.
	statsSig := make(chan os.Signal, 1)
	notifyStatsSignal(statsSig)
	defer signal.Stop(statsSig)
	go logStats(ctx, statsSig, r, stderr, defaultStatsInterval)

	<-ctx.Done()
	// Stop serving before draining: no new frames are accepted while the
	// wait below joins every reader and writer.
	r.Close()
	return 0
}

// wildcardAddr reports whether addr listens on every interface: the empty
// host (":7001", the default), 0.0.0.0, or ::. It deliberately answers false
// for anything it cannot classify - a hostname, or an address net.Listen will
// reject anyway - so the refusal never turns a normal invocation into a
// guessing game; the empty string is the one form net.Listen accepts as
// "all interfaces" without a port, and it is treated as wildcard.
func wildcardAddr(addr string) bool {
	if addr == "" {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// checkOpenBind is the policy behind --external-allowlist: a wildcard bind
// with no access token is refused unless the operator acknowledges an
// external allowlist. The message names the remedy the audit asked for
// (--access-token-file) first, because that is the in-process fix and the one
// that survives a provider firewall change.
func checkOpenBind(addr string, token []byte, externalAllowlist bool) error {
	if len(token) > 0 || externalAllowlist || !wildcardAddr(addr) {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q with no access token: anyone who can reach that port can flood the relay and pin its connection slots (audit S-16). Set --access-token-file PATH, or, when an external allowlist already restricts the port to your validators (a cloud security group, a ufw rule, or the shipped unit's IPAddressDeny/IPAddressAllow), pass --external-allowlist to acknowledge it", addr)
}

// accessTokenMode describes the access-control state for the startup line
// without ever printing the token itself.
func accessTokenMode(token []byte) string {
	if len(token) == 0 {
		return "off"
	}
	return fmt.Sprintf("on (%d bytes, hidden)", len(token))
}

// errHelp is the sentinel parseArgs returns when the operator asked for
// help: run then prints the trust trade to stdout and exits 0.
var errHelp = errors.New("b10coin-relay: help requested")

// parseArgs maps the CLI flags onto the listen address and the relay Options
// (the wiring the tests exercise). It owns the usage printing on stderr for
// every rejected invocation and returns an error for them; --help anywhere in
// the arguments wins, and is signalled with errHelp.
func parseArgs(args []string, stderr io.Writer) (string, relay.Options, error) {
	// Detected before Parse: on a --help the flag package's own usage print
	// (below, through fs.Usage) would duplicate the copy run() sends to
	// stdout, so Usage suppresses itself for that one path.
	help := false
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" {
			help = true
			break
		}
	}
	fs := flag.NewFlagSet("b10coin-relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		out := io.Writer(stderr)
		if help {
			out = io.Discard
		}
		fmt.Fprint(out, helpText)
	}
	addr := fs.String("addr", ":7001", "listen address (all interfaces; validators reach this one)")
	maxFrame := fs.Int("max-frame-bytes", relay.DefaultMaxFrameBytes, "largest frame any connection may send; a larger declared length ends that connection")
	maxConns := fs.Int("max-conns", relay.DefaultMaxConns, "maximum simultaneous connections; excess dials are closed at accept")
	maxPerIP := fs.Int("max-conns-per-ip", relay.DefaultMaxConnsPerIP, "maximum simultaneous connections from one source PREFIX (IPv6 /64, IPv4 /24); excess dials from that prefix are closed at accept")
	queueBytes := fs.Int("write-queue-bytes", relay.DefaultWriteQueueBytes, "per-connection write-queue budget in PAYLOAD BYTES before forwarding drops instead of blocking (floored at max-frame-bytes)")
	queueFrames := fs.Int("write-queue-frames", relay.DefaultWriteQueueFrames, "per-connection write-queue bound in FRAMES (a byte budget cannot bound the queue's per-frame entry memory, so this count does)")
	writeTimeout := fs.Int("write-timeout", int(relay.DefaultWriteTimeout/time.Second), "seconds a connection's write queue may stay backed up before it is closed and its queued bytes and slot released; the queue must drain to empty within it")
	readTimeout := fs.Int("read-timeout", int(relay.DefaultReadTimeout/time.Second), "seconds one frame may take to arrive; expiry closes that connection and releases its slot")
	keepAlive := fs.Int("keepalive", int(relay.DefaultKeepAlive/time.Second), "TCP keepalive probe period in seconds; half-open connections are reaped by the kernel after unanswered probes")
	accessTokenFile := fs.String("access-token-file", "", "path to a file whose bytes are the pre-shared access token (audit N-8; at least 16 bytes). The relay announces the gate with a fixed first frame and a fresh random challenge; each connection must then answer HMAC-SHA-256(token, challenge) or be closed and counted unauthorized, and the relay confirms with HMAC-SHA-256(token, challenge || answer). The token is never sent, is bound to a fresh challenge (not replayable on another connection), and the relay decodes nothing; it still travels in plaintext, so run it over a trusted path")
	accessTimeout := fs.Int("access-timeout", int(relay.DefaultAccessTimeout/time.Second), "seconds an accepted connection may take to answer the access-token challenge before it is closed and its slot released (audit N-7); an honest client answers immediately")
	publishAddr := fs.String("publish-addr", "", "listen address for the snapshot publish endpoint (e.g. 127.0.0.1:7002), which lets every SEAT post the public chain.json to this host. Empty disables it. Requires --access-token-file (the same token the seats already hold) and --publish-dir; a snapshot whose height is BELOW the published one is ignored, so a lagging seat cannot roll the page back")
	publishDir := fs.String("publish-dir", "", "directory the publish endpoint owns; it writes chain.json there atomically. Point it at the website's live directory and let every seat publish, instead of one particular machine pushing over SSH")
	externalAllowlist := fs.Bool("external-allowlist", false, "acknowledge that a WILDCARD --addr with no --access-token-file is safe because something outside this process restricts who can reach the port (a cloud security group, a ufw allowlist, or the shipped unit's IPAddressDeny/IPAddressAllow). Without this, that combination is refused before a listener exists (audit S-16)")

	err := fs.Parse(args)
	switch {
	case help:
		// Help wins wherever it appears in the arguments.
		return "", relay.Options{}, errHelp
	case errors.Is(err, flag.ErrHelp):
		return "", relay.Options{}, errHelp
	case err != nil:
		return "", relay.Options{}, err
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unknown argument %q\n\n", fs.Arg(0))
		fs.Usage()
		return "", relay.Options{}, fmt.Errorf("unknown argument %q", fs.Arg(0))
	}
	var token []byte
	if *accessTokenFile != "" {
		data, err := os.ReadFile(*accessTokenFile)
		if err != nil {
			fmt.Fprintf(stderr, "reading access-token file: %v\n", err)
			return "", relay.Options{}, fmt.Errorf("reading access-token file %q: %w", *accessTokenFile, err)
		}
		// A newline at the end is an editor artifact, not part of a token.
		token = bytes.TrimRight(data, "\r\n")
		if len(token) == 0 {
			fmt.Fprintln(stderr, "the access-token file is empty; remove the flag or give it at least one byte")
			return "", relay.Options{}, fmt.Errorf("access-token file %q is empty", *accessTokenFile)
		}
		// The token is the only credential this relay has, checked once per
		// dial, and it is sent in plaintext. A short one is brute-forced at
		// network speed (a 1-byte token falls in 256 dials), so the floor is
		// enforced HERE, before a listener exists, and on the node side too
		// (tcp.New) - a length limit on one end only is a limit an operator
		// can miss.
		if len(token) < wire.MinRelayAccessTokenBytes {
			fmt.Fprintf(stderr, "the access token is %d bytes; at least %d are required, or it is brute-forced by dialling\n", len(token), wire.MinRelayAccessTokenBytes)
			return "", relay.Options{}, fmt.Errorf("access-token file %q is %d bytes; at least %d are required", *accessTokenFile, len(token), wire.MinRelayAccessTokenBytes)
		}
	}
	// THE OPEN-RELAY REFUSAL (audit S-16). The shipped default was ":7001"
	// with no token, protected only by a firewall rule the deploy README itself
	// softened to "if your provider's UI can". A wildcard bind with neither a
	// token nor an explicit acknowledgement of an external allowlist is now a
	// bad invocation: the shipped default cannot open by accident, and an
	// operator who wants the allowlist-only deployment still can have it by
	// saying so once.
	if err := checkOpenBind(*addr, token, *externalAllowlist); err != nil {
		fmt.Fprintln(stderr, err)
		return "", relay.Options{}, err
	}
	return *addr, relay.Options{
		MaxFrameBytes:    *maxFrame,
		MaxConns:         *maxConns,
		MaxConnsPerIP:    *maxPerIP,
		WriteQueueBytes:  *queueBytes,
		WriteQueueFrames: *queueFrames,
		WriteTimeout:     time.Duration(*writeTimeout) * time.Second,
		ReadTimeout:      time.Duration(*readTimeout) * time.Second,
		KeepAlive:        time.Duration(*keepAlive) * time.Second,
		AccessToken:      token,
		AccessTimeout:    time.Duration(*accessTimeout) * time.Second,
		PublishAddr:      *publishAddr,
		PublishDir:       *publishDir,
	}, nil
}
