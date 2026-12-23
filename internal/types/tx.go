package types

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/cti97/b10coincom/internal/crypto"
	"github.com/cti97/b10coincom/internal/crypto/shrincs"
)

// ed25519PublicKeySize is the expected length of a proposer or signer key.
const ed25519PublicKeySize = ed25519.PublicKeySize

// PQTxContext is the SHRINCS context string for transactions. It keeps an
// account key's transaction signatures separate from any other use of the same
// post-quantum key. The chain identifier is already inside SigningHash; this is
// the scheme's own domain tag on top of it.
const PQTxContext = "b10coin-shrincs-tx-v1"

var (
	ErrUnsupportedTxType = errors.New("types: unsupported transaction type")
	ErrBadSignature      = errors.New("types: bad signature")
	ErrAddressMismatch   = errors.New("types: pubkey does not match sender address")
)

// TxType discriminates the transaction union. Every tag 1..5 is implemented:
// TxTransfer (M1) and TxFaucetClaim (M2), then TxBond, TxUnbond and TxWithdraw
// (M5), whose bodies were filled in behind tags reserved since M1.
//
// The VALUES are frozen. The reservation existed so the encoding could gain the
// staking types without renumbering; changing a tag now would invalidate every
// stored encoding and every signature over one, which is a larger hard fork
// than M5 intends.
type TxType uint8

const (
	TxTransfer    TxType = 1
	TxFaucetClaim TxType = 2
	TxBond        TxType = 3
	TxUnbond      TxType = 4
	TxWithdraw    TxType = 5
)

// Tx is a signed state transition.
//
// The sender's public key travels with the transaction because an address is
// only a hash of that key: the key cannot be recovered from the address, so
// signature verification needs it supplied explicitly.
//
// VALIDITY WINDOW (audit S-19): a signed transaction carries NO expiry or
// height window. Its only bound is the account nonce - once the nonce is
// consumed the transaction can never apply again, and a transfer sits
// spendable indefinitely until then. This is a deliberate, acknowledged
// property, not a latent bug: a window needs a height/timestamp field inside
// the signed body, which is a hard-fork-shaped encoding change. S-1 and S-3
// already spent one such change on the chain identifier and the fee; adding
// the expiry field belongs in the same place (Header has no version field, so
// there is no in-band signal for a second one). Do not add an unsigned
// expiry: an unauthenticated bound is worse than none.
type Tx struct {
	Type   TxType
	From   Address
	PubKey []byte
	Nonce  uint64
	// Fee is the cost the sender pays the protocol for including this
	// transaction (audit S-3). It is signed for EVERY type, so it is never an
	// unauthenticated field that could vary under one transaction ID; a
	// transfer must pay the chain's minimum, and a faucet claim must pay
	// nothing (the protocol pays the claimant; a claim can come from an
	// account holding nothing at all, so charging one would close the faucet).
	Fee uint64

	// TxTransfer only.
	To Address

	// Amount is the sum moved, in sparks (never b10, never a float). It is
	// carried by TxTransfer, TxBond and TxUnbond and by nothing else.
	// TxWithdraw encodes NO body field at all: it asks for what the signer has
	// already bonded to be released, and a release amount would be a second,
	// redundant claim about state rather than a fact the chain derives from the
	// bond record.
	Amount uint64

	// TxFaucetClaim only. The puzzle's parameters are genesis state, not carried
	// on the wire: a claimant and a verifier must agree on them, and if they
	// disagree the claim simply fails to verify. Epoch is the 1-BASED faucet
	// claim epoch (h/EpochBlocks + 1); it is deliberately NOT on a staking
	// transaction, whose committee epoch is 0-based and merely equal in period
	// today. A bond carrying a claim epoch would couple two rules that only
	// accidentally share a value.
	Epoch    uint64
	PowNonce uint64

	// Sig authenticates SigningHash(). Its scheme follows the length of
	// PubKey: 32-byte Ed25519 keys sign with Ed25519 (64 bytes); 48-byte
	// SHRINCS keys sign with the STATELESS mode of SHRINCS 0.2.0 (5,777 bytes).
	// An Ed25519 key is never silently promoted or replayed as a SHRINCS key:
	// the scheme is part of the public key's encoding, and AddressFromPub
	// commits to those exact bytes.
	//
	// Post-quantum accounts are opt-in and can hold, receive and transfer
	// sparks. They cannot bond: a bond seats its key in the consensus
	// committee, whose votes are Ed25519 (state.applyBond refuses the rest).
	Sig []byte
}

// encodeBody renders every field the signature covers: the common prefix, then
// the body of this transaction type.
//
// The prefix - Type(1) | From(20) | len PubKey | Nonce(8) | Fee(8) - is
// byte-identical for every type and MUST stay that way: every block on disk is
// decoded on chain.Open and every stored signature covers these bytes, so a
// prefix change invalidates every chain in every data directory.
func (tx *Tx) encodeBody() []byte {
	e := NewEncoder()
	e.U8(uint8(tx.Type))
	e.Raw(tx.From[:])
	e.VarBytes(tx.PubKey)
	e.U64(tx.Nonce)
	e.U64(tx.Fee)
	switch tx.Type {
	case TxTransfer:
		e.Raw(tx.To[:])
		e.U64(tx.Amount)
	case TxFaucetClaim:
		e.U64(tx.Epoch)
		e.U64(tx.PowNonce)
	case TxBond, TxUnbond:
		// The validator a bond is for is From, the signer: no address is
		// repeated in the body. Amount is 8 bytes, always, so the body has
		// exactly one length here.
		e.U64(tx.Amount)
	case TxWithdraw:
		// No body fields. The signer's bonded balance is state, not input.
	}
	return e.Bytes()
}

// SigningHash is the digest that must be signed. It deliberately excludes
// Sig, so signing is not recursive.
//
// genesisHash is the CHAIN IDENTIFIER the signature is bound to (audit S-1):
// the hash of the chain's genesis, which commits to every genesis parameter.
// Without it a transfer signed on one chain was valid on any other chain that
// shared the same nonce and balance, so a transaction could be replayed across
// a testnet and a community fork, or across a devnet and a testnet. It is a
// domain-separated HashParts part - length-prefixed like every other part, 32
// fixed-width bytes - so no two chains' signatures can be confused and the
// encoding stays canonical.
func (tx *Tx) SigningHash(genesisHash [32]byte) [32]byte {
	return crypto.HashParts([]byte("b10coin-tx"), genesisHash[:], tx.encodeBody())
}

// ID is the transaction identifier used for deduplication and indexing. It
// covers the signature, not only the body (audit S-13).
//
// That is deliberate and was re-checked rather than changed. The audit's
// concern - "the signer can produce unlimited valid IDs for one body and fill
// the pool with copies" - does not hold: Ed25519 signing (crypto.Sign, hence
// ed25519.Sign) is DETERMINISTIC, and a SHRINCS account signs in the
// deterministic stateless mode (opt_rand = pk_seed), so a given key has
// exactly one signature over a given SigningHash. Two byte-different valid
// encodings of "one body"
// therefore require two different signed bodies, i.e. two different
// transactions, and those are bounded downstream by the mempool's per-sender
// transfer cap and its rule that one sender may hold only one pending
// transfer per nonce (audit S-9). Hashing the signature also means a
// malformed or substituted signature cannot collide with the real
// transaction's ID.
func (tx *Tx) ID() [32]byte {
	return crypto.HashParts([]byte("b10coin-txid"), tx.Encode())
}

// Encode returns the canonical wire encoding, signature included. Every tag
// 1..5 encodes its own body, so DecodeTx(tx.Encode()) round-trips for every
// implemented type.
func (tx *Tx) Encode() []byte {
	e := NewEncoder()
	e.Raw(tx.encodeBody())
	e.VarBytes(tx.Sig)
	return e.Bytes()
}

// FramedSize is how many bytes tx costs inside a block's canonical encoding: its
// own encoding plus the minimal varint length prefix Block.Encode writes in
// front of each transaction. It is the unit the producer's per-block byte budget
// accumulates (chain.SelectApplicable), and it is measured from Encode() rather
// than written down, so a change to a field's width cannot leave the budget
// measuring a size the wire no longer produces.
func (tx *Tx) FramedSize() int {
	n := len(tx.Encode())
	return varintLen(n) + n
}

// VerifySignature checks that PubKey matches From and that Sig is valid over
// the chain identifier and the body. genesisHash must be the genesis hash of
// the chain this transaction is being judged for: a transaction signed for
// another chain fails here, which is what makes it unreplayable there.
//
// The public key's LENGTH selects the signature scheme:
//   - 32 bytes: Ed25519, exactly as before post-quantum accounts existed.
//   - 48 bytes: SHRINCS 0.2.0, stateless mode only. VerifyStateless rejects the
//     stateful format even when it would verify under Verify: the safety of a
//     stateful leaf depends on the signer never reusing its counter, and no
//     blockchain rule can establish that from a transaction.
//
// A key of any other length is refused before any signature work. Old
// transactions, addresses and state roots are untouched: 32-byte keys take the
// original path, and the wire encoding already carries variable-length
// PubKey/Sig fields.
func (tx *Tx) VerifySignature(genesisHash [32]byte) error {
	if len(tx.PubKey) == 0 {
		return fmt.Errorf("%w: missing public key", ErrBadSignature)
	}
	if AddressFromPub(tx.PubKey) != tx.From {
		return ErrAddressMismatch
	}
	// SigningHash returns an array, which must be bound to a variable
	// before it can be sliced (a call result is not addressable).
	hash := tx.SigningHash(genesisHash)
	switch len(tx.PubKey) {
	case ed25519PublicKeySize:
		if !crypto.Verify(tx.PubKey, hash[:], tx.Sig) {
			return ErrBadSignature
		}
	case shrincs.PublicKeySize:
		if !shrincs.VerifyStateless(hash[:], tx.Sig, []byte(PQTxContext), tx.PubKey) {
			return ErrBadSignature
		}
	default:
		return fmt.Errorf("%w: unsupported public key length %d (want 32-byte Ed25519 or 48-byte SHRINCS)", ErrBadSignature, len(tx.PubKey))
	}
	return nil
}

// IsValidatorKey reports whether pub is a key consensus can seat. Validator
// votes, proposals, checkpoints and peer exchange are Ed25519, so only a
// 32-byte Ed25519 public key may bond; a post-quantum account key holds and
// transfers coins but is not a validator identity.
func IsValidatorKey(pub []byte) bool { return len(pub) == ed25519PublicKeySize }

// DecodeTx parses a canonical transaction encoding. It accepts the implemented
// types 1..5 and rejects 0 and 6+ as ErrUnsupportedTxType, along with trailing
// bytes and any over-long field.
func DecodeTx(b []byte) (*Tx, error) {
	d := NewDecoder(b)
	rawType, err := d.U8()
	if err != nil {
		return nil, err
	}
	tx := &Tx{Type: TxType(rawType)}
	// The implemented tags are contiguous 1..5. Testing the range rather than
	// listing the three new tags keeps a future reservation from silently
	// becoming decodable: a reserved tag is still not a transaction.
	if tx.Type < TxTransfer || tx.Type > TxWithdraw {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedTxType, rawType)
	}
	if tx.From, err = d.Fixed20(); err != nil {
		return nil, err
	}
	if tx.PubKey, err = d.VarBytes(); err != nil {
		return nil, err
	}
	if tx.Nonce, err = d.U64(); err != nil {
		return nil, err
	}
	if tx.Fee, err = d.U64(); err != nil {
		return nil, err
	}
	switch tx.Type {
	case TxTransfer:
		if tx.To, err = d.Fixed20(); err != nil {
			return nil, err
		}
		if tx.Amount, err = d.U64(); err != nil {
			return nil, err
		}
	case TxFaucetClaim:
		if tx.Epoch, err = d.U64(); err != nil {
			return nil, err
		}
		if tx.PowNonce, err = d.U64(); err != nil {
			return nil, err
		}
	case TxBond, TxUnbond:
		// The body is exactly one fixed-width amount (8 bytes). There is no
		// length prefix to misread: a missing byte is ErrShortBuffer and an
		// extra one is ErrTrailingBytes.
		if tx.Amount, err = d.U64(); err != nil {
			return nil, err
		}
	case TxWithdraw:
		// No body fields; Done() below is what makes one extra byte an error.
	}
	if tx.Sig, err = d.VarBytes(); err != nil {
		return nil, err
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return tx, nil
}

// Equal reports whether two transactions are byte-identical when encoded.
// A nil receiver or nil argument is never equal (and never panics): a nil
// value is not a transaction, so it matches nothing.
func (tx *Tx) Equal(other *Tx) bool {
	if tx == nil || other == nil {
		return false
	}
	return bytes.Equal(tx.Encode(), other.Encode())
}
