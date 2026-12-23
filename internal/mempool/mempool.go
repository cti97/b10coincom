// Package mempool holds validated transactions waiting to be included in a
// block.
//
// Admission is STATEFUL (audit R-1). A transaction is judged against the head
// state a block would execute now, before the pool pays for anything, so a
// faucet claim whose epoch, claim marker, nonce or cheap outer puzzle is wrong
// never enters - and never costs the node an Argon2id evaluation later. The
// pool also reserves capacity for ordinary transfers so a claim flood cannot
// wedge the ingest path.
package mempool

import (
	"errors"
	"fmt"
	"sync"

	"github.com/cti97/b10coincom/internal/faucet"
	"github.com/cti97/b10coincom/internal/state"
	"github.com/cti97/b10coincom/internal/types"
)

var (
	ErrDuplicate = errors.New("mempool: transaction already present")
	ErrFull      = errors.New("mempool: at capacity")
	// ErrClaimPoolFull reports that the faucet-claim sub-pool is full. The pool
	// reserves room for ordinary transfers, so this is the bound a claim flood
	// hits instead of consuming the whole pool (audit R-1).
	ErrClaimPoolFull = errors.New("mempool: faucet-claim sub-pool is full")
	// ErrSenderLimit reports that one sender already holds its share of the
	// pool. Counting pending transactions per sender is what makes the cap
	// stateful: a stateless per-transaction ceiling is bypassed by sending more
	// transactions, a per-sender count is not (audit R-1).
	ErrSenderLimit = errors.New("mempool: too many pending transactions from this sender")
	// ErrBadPrePuzzle reports a faucet claim that did not solve the cheap outer
	// puzzle. It is rejected after ONE BLAKE3 hash, never an Argon2id
	// evaluation (audit R-1/S-4).
	ErrBadPrePuzzle = errors.New("mempool: faucet claim does not solve the cheap outer puzzle")
)

// MaxFaucetClaimsPerBlock bounds how many faucet claims the pool will hand to a
// single block when the chain's own bound is no tighter. A claim costs a full
// Argon2id evaluation to verify - ~0.125 s at the testnet tuning (8 MiB x 1
// pass; a Pi-4 estimate pending
// re-measurement, cost basis in Testnet's tuning comment) - and a block is
// attacker-chosen input, so without a bound a pool full of claims that passed
// the cheap outer puzzle would still hand block production a large multiple of
// Argon2id work per block. Ordinary transactions are not bounded here: they are
// cheap to validate and the block size limits already cap them.
//
// It is a CEILING, not the bound actually used: Take hands out
// min(this, state.Params().MaxClaimsPerBlock) claims, because the state's
// parameter is the consensus rule and a genesis may legally set it lower than
// this constant (audit S-6). A genesis that sets it HIGHER cannot raise the
// pool's hand-out past this value.
//
// The value 8 is a judgment call, not a derivation. At the testnet tuning it
// permits a worst-case block of 8 x ~0.125 s = ~1.0 s of Argon2id work against
// the 2_000 ms block interval, so it caps the amplification a flooder can force
// at roughly half the interval. Both figures are Pi-4 estimates pending
// re-measurement (Testnet's tuning comment carries the arithmetic), so the
// margin rides on one unverified number.
const MaxFaucetClaimsPerBlock = 8

// MaxFaucetClaimsPerPool is the most faucet claims the pool holds at once,
// independent of its total capacity. The pool keeps the remaining slots for
// ordinary transfers, which is what stops a claim flood from making every
// honest POST /tx return ErrFull for the 1,250 blocks (about 42 minutes) it
// takes Take to drain a full pool at MaxFaucetClaimsPerBlock per block (audit
// R-1).
//
// The pool takes at most max/8 claims for capacities below
// 8*MaxFaucetClaimsPerPool, so a small pool still keeps most of its slots for
// transfers. The value 64 is a judgment call: at 8 claims per block it drains
// in 8 blocks (~16 s at the 2_000 ms interval), which bounds how long a claim
// flood can occupy the sub-pool.
const MaxFaucetClaimsPerPool = 64

// MaxClaimAgeBlocks is how many times Take may pass a faucet claim over before
// the pool drops it. Take runs once per block, so this is an age in blocks. It
// exists so a claim stuck behind a saturated per-block claim bound cannot hold
// a sub-pool slot forever (audit R-1).
//
// It is deliberately larger than the number of blocks a claim needs to drain a
// full sub-pool (MaxFaucetClaimsPerPool / MaxFaucetClaimsPerBlock = 8): an
// honest claim is handed to a block within a few blocks and is never skipped
// 32 times, so ageing never removes a pending transaction that a block would
// have taken. Nothing is ever evicted to make room for an arriving
// transaction; a full pool refuses it instead, so a fresh flood can never
// displace an older honest transaction.
const MaxClaimAgeBlocks = 32

// MaxPendingTransfersPerSender bounds how many ordinary transfers one sender
// may hold in the pool. The bound is on the sender's pending COUNT, not on one
// transaction, so more transactions do not bypass it. It does not stop a
// sender with many keys: every address gets its own allowance, and deriving
// fresh addresses is free (audit R-1, stated rather than implied).
const MaxPendingTransfersPerSender = 64

// maxPendingClaimsPerSender bounds faucet claims per address. One is enough:
// the state machine already allows one claim per key per epoch, and the pool
// admits a claim only for the current or the next epoch, so a second pending
// claim from the same key can only be a duplicate of that rule.
const maxPendingClaimsPerSender = 1

// HeadView returns the chain's head state and head height. The pool calls it
// once per Add batch, BEFORE any costly verification, to judge a transaction
// against the state a block would execute now (audit R-1). It is a function,
// not an interface, so a test can construct exactly the head it wants from a
// plain state.State and the pool imports no chain.
type HeadView func() (*state.State, uint64)

// entry is one pending transaction plus the bookkeeping admission and ageing
// need: its ID (computed once, at admission, so Remove/forget/Take never
// re-encode and re-hash the transaction - audit O-9), its sender (the address
// its signature is bound to) and how many times Take has passed it over.
type entry struct {
	tx      types.Tx
	id      [32]byte
	sender  types.Address
	skipped uint32
}

// Mempool is a bounded, deduplicated set of pending transactions. It is
// safe for concurrent use: mu guards every field, because one process may
// serve the RPC server (Add via POST /tx, Len via GET /status) while the
// node loop runs Take.
type Mempool struct {
	max         int
	maxClaims   int
	genesisHash [32]byte
	// head is the stateful view admission is judged against. It is set once at
	// construction and never replaced; the chain it closes over advances under
	// its own lock, and HeadView returns a consistent (state, height) pair.
	head HeadView
	// preTarget is the cheap outer puzzle's target admission checks a faucet
	// claim against. It is a LOCAL POLICY default (faucet.PreTarget), not a
	// genesis parameter: it changes no transaction byte and no state root. It
	// is a field, not a constant read at the call site, so a test can lower it
	// to isolate the stateful checks from the puzzle cost; the shipped value is
	// pinned by TestDefaultPreTargetIsTheFaucetPolicy.
	preTarget [32]byte
	// verifyHook, when non-nil, replaces the real signature check in verify. It
	// exists so a test can inject a blocking check and prove deterministically
	// that verification happens OUTSIDE the pool lock (audit S-10). It is nil in
	// production and unexported, so no caller outside this package can weaken
	// admission.
	verifyHook func(*types.Tx) error

	mu   sync.RWMutex
	txs  []entry
	seen map[[32]byte]struct{}
	// claims is the number of pending faucet claims; pending counts every
	// pending transaction per sender and pendingClaims only the claims.
	claims        int
	pending       map[types.Address]int
	pendingClaims map[types.Address]int
	// pendingNonces records the nonces of ordinary (NON-CLAIM) transactions
	// already in the pool, per sender: transfers and the three staking types.
	// They are admitted against head state, and head state only advances when a
	// block executes: two transactions from one sender carrying the SAME nonce
	// both pass the "not below the head nonce" floor, so without this set both
	// would sit in the pool, be handed to two different block builders, and one
	// would fail at execution time - or, on one proposer, produce a block whose
	// transactions cannot all apply. The per-sender cap already bounds how MANY
	// one sender holds; this set makes the nonces distinct. (audit S-9)
	//
	// A faucet claim is excluded on purpose: claim admission already allows at
	// most one pending claim per key and pins its nonce to the head nonce, so
	// the claim's own rule is stricter than this set. Every other type is
	// included, staking included - a proposer handed two Bonds from one key at
	// one nonce would build a block whose second transaction cannot apply. (M5)
	pendingNonces map[types.Address]map[uint64]struct{}
	// pendingUnbonded is the summed spark amount of the TxUnbond transactions
	// already pending from one sender (audit N-4). An Unbond's remainder is a
	// fact about the state the transaction will EXECUTE against, not about the
	// head: a sender with a 1,500 bond may submit unbond 500 (leaving the
	// 1,000 floor) and then unbond 1,000 (a full exit after the first). Judged
	// against the head alone the second leaves 500 - below the floor - and is
	// refused although it is legal once its predecessor applies. The pool
	// already counts pending transactions per sender (pending, pendingNonces),
	// so the missing fact was only their AMOUNT; this map carries it and
	// forget releases it with every Take, Remove or ageing drop.
	//
	// It is a SUM, not a nonce-ordered ledger. That admits the pipeline the CLI
	// and a hand-built submitter produce (submission order is nonce order) and
	// leaves one narrow refusal: a later nonce submitted BEFORE the earlier
	// unbond it depends on is judged against a head bond the earlier has not
	// consumed yet. Such a pair could not execute in that order anyway - its
	// first transaction already left a sub-floor remainder - so the refusal is
	// correct for the order it arrived in; resubmitting after the first lands
	// works. See admitStake.
	pendingUnbonded map[types.Address]uint64
}

// New builds a pool of max transactions for the chain identified by
// genesisHash, admitting against head. The view is a required constructor
// argument, not a setter, so a pool can never be built and then run without
// the stateful admission the chain depends on; passing nil panics, which is a
// wiring bug caught at startup rather than a silent hole in the ingest path.
func New(max int, genesisHash [32]byte, head HeadView) *Mempool {
	if head == nil {
		panic("mempool: New requires a head-state view; a pool that cannot see head state cannot admit (audit R-1)")
	}
	if max < 0 {
		max = 0
	}
	return &Mempool{
		max:             max,
		maxClaims:       claimCapacity(max),
		genesisHash:     genesisHash,
		head:            head,
		preTarget:       faucet.PreTarget(),
		seen:            make(map[[32]byte]struct{}),
		pending:         make(map[types.Address]int),
		pendingClaims:   make(map[types.Address]int),
		pendingNonces:   make(map[types.Address]map[uint64]struct{}),
		pendingUnbonded: make(map[types.Address]uint64),
	}
}

// claimCapacity is how many faucet claims a pool of max total slots will hold:
// at most MaxFaucetClaimsPerPool, and never more than one eighth of a smaller
// pool, so the majority of every pool stays available to ordinary transfers.
func claimCapacity(max int) int {
	c := MaxFaucetClaimsPerPool
	if eighth := max / 8; eighth < c {
		c = eighth
	}
	if c < 1 {
		c = 1
	}
	if c > max {
		c = max
	}
	return c
}

// verify runs one transaction's signature check. It is the only place the
// chain identifier meets the transaction, and it is a method so the test hook
// above can substitute a deterministic check without a caller ever being able
// to (audit S-10).
func (m *Mempool) verify(tx *types.Tx) error {
	if m.verifyHook != nil {
		return m.verifyHook(tx)
	}
	return tx.VerifySignature(m.genesisHash)
}

// Add validates and inserts transactions, returning one error per input in the
// same order. Insertion of one transaction never blocks another.
//
// Each transaction is checked in order: signature, duplicate, total capacity,
// then the stateful rule for its type. The head state is snapshotted once for
// the batch, because admission is a policy against the state the transactions
// arrived into and one consistent snapshot is what a batch deserves.
func (m *Mempool) Add(txs []types.Tx) []error {
	// Phase 1, WITHOUT the pool lock: every signature check. Ed25519
	// verification dominates the cost of admission, and a batch may carry
	// MaxTxsPerBlock = 10,000 transactions (the consensus driver's re-add after
	// a failed block). Holding the write lock across them - the pre-fix shape -
	// blocked /status (Len's RLock) and Take for seconds (audit S-10). m.verify
	// is immutable after New, so reading it here is safe.
	sigErrs := make([]error, len(txs))
	for i := range txs {
		sigErrs[i] = m.verify(&txs[i])
	}

	// Phase 2, under the lock: the cheap stateful admission and the inserts.
	// Everything that touches the pool's own maps - dedup, capacity, the
	// per-sender counts, the pending-nonce set - is serialised here, and the
	// head snapshot is taken here so a batch is judged against one consistent
	// state, exactly as before.
	m.mu.Lock()
	defer m.mu.Unlock()
	errs := make([]error, len(txs))
	st, headHeight := m.head()
	for i := range txs {
		if err := sigErrs[i]; err != nil {
			errs[i] = err
			continue
		}
		tx := txs[i]
		id := tx.ID()
		if _, dup := m.seen[id]; dup {
			errs[i] = ErrDuplicate
			continue
		}
		if len(m.txs) >= m.max {
			errs[i] = ErrFull
			continue
		}
		sender := tx.From
		switch tx.Type {
		case types.TxFaucetClaim:
			if err := m.admitClaim(&tx, st, headHeight); err != nil {
				errs[i] = err
				continue
			}
		case types.TxTransfer:
			if err := m.admitNonClaim(&tx, st); err != nil {
				errs[i] = err
				continue
			}
		case types.TxBond, types.TxUnbond, types.TxWithdraw:
			if err := m.admitStake(&tx, st, headHeight); err != nil {
				errs[i] = err
				continue
			}
		}
		m.insert(tx, id, sender)
	}
	return errs
}

// admitNonClaim applies the stateful rules shared by every non-claim
// transaction: a transfer, and (M5) the staking types, which add their own map
// lookups in admitStake on top of this. The per-sender cap is counted from the
// pool's own state, so it cannot be bypassed by sending more transactions; the
// nonce floor refuses a transaction whose replay counter has already been spent
// by the head state. A future nonce is still admitted: it may become applicable
// when its predecessors land. The block filter orders each sender's batch by
// nonce before selecting it and returns a still-ahead candidate to the pool
// instead of dropping it (audit S-17); a transaction that never becomes
// applicable ages out through the same capacity and per-sender bounds as any
// other unapplied one.
//
// The transfer's balance rule is deliberately NOT duplicated here: a transfer
// is admitted on its bytes and judged at execution. The staking types are the
// exception because their admission is free (Unbond and Withdraw carry no fee
// at all) and the facts that rule them out - no balance, no bond, no unbonding
// record - are single map lookups (audit ST-5; see admitStake).
func (m *Mempool) admitNonClaim(tx *types.Tx, st *state.State) error {
	if m.pending[tx.From] >= MaxPendingTransfersPerSender {
		return fmt.Errorf("%w: %d pending from %x", ErrSenderLimit, m.pending[tx.From], tx.From[:])
	}
	if acc := st.Get(tx.From); tx.Nonce < acc.Nonce {
		return fmt.Errorf("%w: nonce %d, account nonce is %d", state.ErrBadNonce, tx.Nonce, acc.Nonce)
	}
	// The same nonce already pending from this sender: the two transactions
	// are distinct (their IDs differ, so dedup does not catch them) but only
	// one can ever execute at that nonce. Refuse the second here rather than
	// let a block carry a transaction it cannot apply. (audit S-9)
	if set := m.pendingNonces[tx.From]; set != nil {
		if _, dup := set[tx.Nonce]; dup {
			return fmt.Errorf("%w: nonce %d is already pending from %x", state.ErrBadNonce, tx.Nonce, tx.From[:])
		}
	}
	return nil
}

// admitStake is the staking types' admission: the shared non-claim rules plus
// the cheap stateful map lookups that make a stake transaction impossible
// against the head state. It is the same shape as admitClaim, and for the same
// reason: a staking transaction costs the pool a slot and a signature check, and
// Unbond and Withdraw carry no fee at all, so nothing in the transaction itself
// prices a flood from keys that hold nothing (audit ST-5).
//
// The lookups mirror the state machine's OWN refusals, with apply.go's errors,
// so an admission refusal and an execution refusal are the same sentence:
//
//   - a state with no staking configuration fails every stake transaction with
//     ErrStakeUnconfigured (state.stakeConfigured), so it refuses them here, as
//     admitClaim refuses a claim when EpochBlocks is zero;
//   - a Bond must be paid for out of the spendable balance: amount + fee over
//     the balance is ErrInsufficientFunds, formed as a subtraction so it cannot
//     wrap (applyBond's ErrBalanceOverflow arm is thereby also refused, not
//     reproduced);
//   - an Unbond cannot exceed the bond, so an address holding none is refused
//     with ErrUnbondExceedsBond;
//   - a Withdraw needs at least one unbonding record MATURE at the next block
//     (head+1, the earliest height it can apply at): with none - or with only
//     records still in cooldown - it can never apply to the next block, so it is
//     refused with ErrNothingToWithdraw (audit C-3; a record that matures later
//     can be resubmitted then). The sub-floor-remainder half of the same finding
//     is mirrored from applyUnbond below.
//
// These are the IMPOSSIBILITY facts, not a second copy of the transition: the
// minimum-stake rule, the fee floor and maturity (a height-dependent fact) are
// still judged only at execution.
//
// The cost, stated: a Bond submitted in the same batch as the transfer that
// funds it is refused until that transfer lands, and an Unbond submitted
// alongside the Bond that creates its bond is refused the same way, because
// admission judges the head state. Transfers keep only the nonce rules, so the
// funding transaction is admitted and a resubmission one block later succeeds.
// The alternative - admitting stake transactions that cannot apply - is the
// free flood this closes.
func (m *Mempool) admitStake(tx *types.Tx, st *state.State, headHeight uint64) error {
	if err := m.admitNonClaim(tx, st); err != nil {
		return err
	}
	p := st.Params()
	if p.MinStake == 0 || p.UnbondingEpochs == 0 || p.EpochBlocks == 0 {
		return fmt.Errorf("%w: MinStake %d, UnbondingEpochs %d, EpochBlocks %d",
			state.ErrStakeUnconfigured, p.MinStake, p.UnbondingEpochs, p.EpochBlocks)
	}
	// A bond seats tx.PubKey in the committee (state.applyBond), and consensus
	// votes are Ed25519. Refuse a non-Ed25519 key here for the same reason the
	// state refuses it: such a Bond can never apply, and parking it would only
	// hold a slot. Transfers from the same post-quantum account are unaffected.
	if tx.Type == types.TxBond && !types.IsValidatorKey(tx.PubKey) {
		return fmt.Errorf("%w: got a %d-byte key", state.ErrValidatorKeyNotEd25519, len(tx.PubKey))
	}
	switch tx.Type {
	case types.TxBond:
		acc := st.Get(tx.From)
		if tx.Amount > acc.Balance || tx.Fee > acc.Balance-tx.Amount {
			return fmt.Errorf("%w: balance %d, bond %d + fee %d", state.ErrInsufficientFunds, acc.Balance, tx.Amount, tx.Fee)
		}
	case types.TxUnbond:
		// Judge the remainder against the bond that will REMAIN when this
		// transaction executes, not the head bond alone (audit N-4): unbonds
		// already admitted from this sender will consume their part of the bond
		// first. The sum is an upper bound on what can execute ahead of this
		// transaction, so a transaction whose remainder under it is legal (zero
		// or at least MIN_STAKE) is one a block can apply.
		bonded := st.Bonded(tx.From)
		pending := m.pendingUnbonded[tx.From]
		if pending > bonded {
			pending = bonded // hand-built bookkeeping can never leave a negative bond
		}
		effective := bonded - pending
		if tx.Amount > effective {
			if pending > 0 {
				return fmt.Errorf("%w: unbond %d, bonded %d with %d already pending", state.ErrUnbondExceedsBond, tx.Amount, bonded, pending)
			}
			return fmt.Errorf("%w: unbond %d, bonded %d", state.ErrUnbondExceedsBond, tx.Amount, bonded)
		}
		// THE CANDIDACY FLOOR, MIRRORED (audit C-3). applyUnbond refuses a
		// remainder that is positive and below MIN_STAKE, so a transaction that
		// would leave one can never apply: admitting it only parks a slot that
		// SelectApplicable then rejects on every block. Same rule, same sentence
		// as the state's, one subtraction here so it costs no transition.
		//
		// A LEGITIMATE PIPELINE USED TO BE REFUSED HERE (audit N-4): a bond of
		// 1,500, an unbond of 500 (leaving the 1,000 floor), then an unbond of
		// 1,000 that is a full exit after the first. Against the head bond the
		// second left 500 and was refused although it is legal once the first
		// applies. The pending-unbond sum above makes the second one's effective
		// bond 1,000, so this is now a full exit (remainder zero). The sum still
		// refuses a pair whose combined exit would leave a sub-floor bond, which
		// no execution order could apply.
		if remainder := effective - tx.Amount; remainder != 0 && remainder < p.MinStake {
			return fmt.Errorf("%w: unbond %d of %d would leave %d bonded, below the minimum %d; exit in full or leave at least the minimum",
				state.ErrStakeBelowMinimum, tx.Amount, effective, remainder, p.MinStake)
		}
	case types.TxWithdraw:
		// A record MATURE AT THE NEXT BLOCK (audit C-3). This used to accept any
		// record at all, so an address whose only record was still in cooldown
		// could park its per-sender cap of fee-free Withdraws that failed in
		// SelectApplicable on every block. Maturity is a height fact and the pool
		// judges the head state: the earliest height this transaction can apply is
		// head+1, and a record that matures later can be resubmitted then - the
		// documented workflow already says "once the chain is at or past it".
		if !st.HasMatureUnbonding(tx.From, headHeight+1) {
			return fmt.Errorf("%w: %x holds no unbonding record mature at height %d (a record still in cooldown can be withdrawn once the chain reaches its release height)",
				state.ErrNothingToWithdraw, tx.From[:], headHeight+1)
		}
	}
	return nil
}

// admitClaim runs the cheap, stateful checks a faucet claim must pass before
// the pool keeps it. Every check here is a map lookup, a type comparison or one
// BLAKE3 hash; none is an Argon2id evaluation. That ordering is the fix: the
// expensive proof is only ever evaluated later, by a block builder, and only
// for claims that already cleared this door.
func (m *Mempool) admitClaim(tx *types.Tx, st *state.State, headHeight uint64) error {
	// The claim sub-pool is a separate bound from total capacity: it is what
	// leaves room for transfers under a claim flood.
	if m.claims >= m.maxClaims {
		return fmt.Errorf("%w: %d claims already pending", ErrClaimPoolFull, m.claims)
	}
	if m.pendingClaims[tx.From] >= maxPendingClaimsPerSender {
		return fmt.Errorf("%w: %d pending claim(s) from %x", ErrSenderLimit, m.pendingClaims[tx.From], tx.From[:])
	}

	p := st.Params()
	if p.EpochBlocks == 0 {
		return fmt.Errorf("%w: claims are not parameterised on this chain", state.ErrWrongEpoch)
	}
	// The claim must carry the epoch of the block that could apply it next, or
	// the epoch that is current now (a claim solved just before the head
	// advanced). Epoch(h) = h/EpochBlocks + 1.
	nextHeight := headHeight + 1
	headEpoch := headHeight/p.EpochBlocks + 1
	nextEpoch := nextHeight/p.EpochBlocks + 1
	if tx.Epoch != headEpoch && tx.Epoch != nextEpoch {
		return fmt.Errorf("%w: claim for epoch %d; current %d, next %d",
			state.ErrWrongEpoch, tx.Epoch, headEpoch, nextEpoch)
	}

	acc := st.Get(tx.From)
	// One claim per key per epoch. The state machine enforces this at apply
	// time; refusing it here is the same rule, applied before the claim can
	// occupy a slot or cost a puzzle.
	if acc.ClaimedEpoch >= tx.Epoch {
		return fmt.Errorf("%w: last claimed in epoch %d, claim is for epoch %d",
			state.ErrClaimTooSoon, acc.ClaimedEpoch, tx.Epoch)
	}
	// A claim spends the account's replay counter like any transaction. The
	// per-sender cap above means no other claim from this key is pending, so
	// the claim's nonce must match the head state exactly.
	if tx.Nonce != acc.Nonce+uint64(m.pendingClaims[tx.From]) {
		return fmt.Errorf("%w: got %d, want %d", state.ErrBadNonce, tx.Nonce, acc.Nonce)
	}
	// The cheap outer puzzle (audit S-4): one BLAKE3 hash rejects a claim whose
	// nonce never solved it. This is where the audit's flood - fresh keys,
	// random PowNonce - dies, for the cost of a hash rather than a puzzle.
	if !faucet.MeetsTarget(faucet.PreDigest(tx.PubKey, tx.Epoch, tx.PowNonce), m.preTarget) {
		return ErrBadPrePuzzle
	}
	return nil
}

// insert records an admitted transaction and its bookkeeping. The ID is
// passed in (already computed by Add) so it is encoded and hashed exactly
// once per transaction, not again on every lookup.
func (m *Mempool) insert(tx types.Tx, id [32]byte, sender types.Address) {
	m.txs = append(m.txs, entry{tx: tx, id: id, sender: sender})
	m.seen[id] = struct{}{}
	m.pending[sender]++
	if tx.Type != types.TxFaucetClaim {
		set := m.pendingNonces[sender]
		if set == nil {
			set = make(map[uint64]struct{})
			m.pendingNonces[sender] = set
		}
		set[tx.Nonce] = struct{}{}
	}
	if tx.Type == types.TxUnbond {
		m.pendingUnbonded[sender] += tx.Amount
	}
	if tx.Type == types.TxFaucetClaim {
		m.claims++
		m.pendingClaims[sender]++
	}
}

// forget removes one entry's bookkeeping. The caller removes the entry itself.
func (m *Mempool) forget(e entry) {
	delete(m.seen, e.id)
	if n := m.pending[e.sender]; n <= 1 {
		delete(m.pending, e.sender)
	} else {
		m.pending[e.sender] = n - 1
	}
	if e.tx.Type != types.TxFaucetClaim {
		if set := m.pendingNonces[e.sender]; set != nil {
			delete(set, e.tx.Nonce)
			if len(set) == 0 {
				delete(m.pendingNonces, e.sender)
			}
		}
	}
	if e.tx.Type == types.TxUnbond {
		if n := m.pendingUnbonded[e.sender]; n <= e.tx.Amount {
			delete(m.pendingUnbonded, e.sender)
		} else {
			m.pendingUnbonded[e.sender] = n - e.tx.Amount
		}
	}
	if e.tx.Type == types.TxFaucetClaim {
		m.claims--
		if n := m.pendingClaims[e.sender]; n <= 1 {
			delete(m.pendingClaims, e.sender)
		} else {
			m.pendingClaims[e.sender] = n - 1
		}
	}
}

// Take removes and returns up to max transactions, in insertion order. At
// most claimBoundLocked() of them are faucet claims: each claim costs a full
// Argon2id evaluation to verify, so claims encountered beyond that bound are
// skipped and left in the pool for a later block instead of being handed over
// or dropped. The bound is the STATE's own per-block claim parameter where it
// engages one (audit S-6) capped by this package's anti-amplification courtesy,
// never the constant alone. A non-positive max removes nothing and returns an
// empty slice.
//
// A claim that Take passes over ages: after claimAgeLimitLocked skips it is
// dropped. Only claims age, and only from being skipped - the policy never
// evicts a transaction to make room for a newer one, so a fresh flood cannot
// push out an older honest transaction. The age limit follows the hand-out
// rate, so lowering the bound to the state's does not age out claims that are
// merely waiting their turn.
func (m *Mempool) Take(max int) []types.Tx {
	m.mu.Lock()
	defer m.mu.Unlock()
	if max <= 0 {
		return []types.Tx{}
	}
	claimBound := MaxFaucetClaimsPerBlock
	ageLimit := uint32(MaxClaimAgeBlocks)
	// The head is consulted only when a claim is actually pending: a claim-free
	// Take is the common case and needs neither the chain's read lock nor the
	// bound. m.claims is maintained by insert/forget, so it cannot miss one.
	if m.claims > 0 {
		claimBound = m.claimBoundLocked()
		ageLimit = m.claimAgeLimitLocked(claimBound)
	}
	var out []types.Tx
	keep := m.txs[:0]
	claims := 0
	for i := range m.txs {
		e := m.txs[i]
		// The total still respects max, and once it is reached everything
		// remaining stays in the pool - claims and transfers alike. A claim
		// past the per-block claim bound is skipped by the same path.
		if len(out) >= max || (e.tx.Type == types.TxFaucetClaim && claims >= claimBound) {
			if e.tx.Type == types.TxFaucetClaim {
				e.skipped++
				if e.skipped > ageLimit {
					m.forget(e)
					continue
				}
			}
			keep = append(keep, e)
			continue
		}
		if e.tx.Type == types.TxFaucetClaim {
			claims++
		}
		out = append(out, e.tx)
		m.forget(e)
	}
	m.txs = keep
	// Preserve the pre-bounding contract: Take always returns a non-nil
	// slice, empty when the pool is empty or nothing qualified.
	if out == nil {
		out = []types.Tx{}
	}
	return out
}

// claimBoundLocked is how many faucet claims ONE Take may hand to a block: the
// state machine's own per-block bound where the head state engages one, capped
// by the pool's anti-amplification courtesy. The state bound is the CONSENSUS
// rule - state.ApplyBlock refuses a block carrying more, before evaluating any
// puzzle - so the pool must never hand out more than it. A genesis may legally
// set MaxClaimsPerBlock below 8, and before this the pool always handed out up
// to 8: the chain refused the over-bound block, the batch was re-added, and the
// proposer never proposed at all (audit S-6).
//
// The value comes from the SAME HeadView admission already uses, under the same
// lock: Add calls m.head() while holding m.mu, so this adds no lock, no lock
// order and no snapshot of its own. It cannot be stale either - state.Params is
// set once when a state is created from genesis and never written
// (NewWithParams stores it, Clone copies it), so every state a chain ever holds,
// including the head, carries the same bound. That is unlike the
// height-dependent rules admission reads from the same view, whose value does
// advance with the head. A ZERO bound means "not engaged" for legacy
// unparameterised states (state.ApplyBlock skips the check there), so the
// courtesy constant stays the only bound in that case, exactly as before.
func (m *Mempool) claimBoundLocked() int {
	bound := MaxFaucetClaimsPerBlock
	if st, _ := m.head(); st != nil {
		if p := st.Params().MaxClaimsPerBlock; p > 0 && p < uint64(bound) {
			bound = int(p)
		}
	}
	return bound
}

// claimAgeLimitLocked is the number of skips after which a passed-over claim is
// dropped. MaxClaimAgeBlocks is the floor, but it is only large enough while
// the hand-out rate is the courtesy constant: a genesis bound below it drains
// the claim sub-pool more slowly, and a claim merely waiting its turn must not
// age out (at a bound of 1 a full 64-claim sub-pool needs 64 blocks to drain,
// and a fixed 32-skip limit would destroy half of it).
//
// The limit is therefore the most blocks a claim can spend waiting behind the
// bound: at least one claim is handed out per Take while any remain (the bound
// is never below 1), so a claim that was at position p when it was admitted is
// taken by block ceil((p+1)/bound) and accumulates at most
// ceil(maxClaims/bound)-1 skips. It is derived from the pool's claim CAPACITY,
// not from the current pending count, because the count shrinks as the front
// drains and a shrinking limit would age out exactly the claims that have
// waited longest. With the shipped rate (8) and capacity (64) this is 8, so the
// MaxClaimAgeBlocks floor keeps the shipped behaviour unchanged.
func (m *Mempool) claimAgeLimitLocked(claimBound int) uint32 {
	limit := uint32(MaxClaimAgeBlocks)
	if claimBound > 0 {
		if need := (m.maxClaims + claimBound - 1) / claimBound; need > int(limit) {
			limit = uint32(need)
		}
	}
	return limit
}

// Remove drops a transaction by ID, used when a block includes it.
//
// The scan is O(n) in the pool size (audit O-9). That is accepted rather than
// fixed: the pool is bounded (1,000 on a real node), Remove is not on the
// block-production path (the driver's selection relies on Take/filters, not
// this), and an index from ID to slot would have to be rebuilt on every
// removal anyway - a linked list is the only structure that would make it
// constant time, at the cost of worse cache behaviour everywhere else. The
// previously quadratic-looking part - recomputing each entry's ID() while
// scanning - is gone: the ID is now stored in the entry.
func (m *Mempool) Remove(id [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.seen[id]; !ok {
		return
	}
	for i := range m.txs {
		if m.txs[i].id == id {
			m.forget(m.txs[i])
			m.txs = append(m.txs[:i], m.txs[i+1:]...)
			return
		}
	}
}

func (m *Mempool) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.txs)
}
