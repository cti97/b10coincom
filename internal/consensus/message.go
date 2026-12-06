// Package consensus implements b10coin's Byzantine-fault-tolerant agreement.
//
// The engine is a PURE STATE MACHINE. It never reads a clock, never starts a
// goroutine, and never touches the network: the driver feeds it messages and
// timeout events and carries its outgoing messages away. That is what makes a
// failing run reproducible from a seed, and it is what lets M4 swap the
// in-process simulator for real sockets without touching this package.
package consensus

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/cti97/b10coincom/internal/crypto"
	"github.com/cti97/b10coincom/internal/types"
)

// MsgType discriminates the consensus message union. It is a wire value: never
// renumber these.
type MsgType uint8

const (
	MsgProposal  MsgType = 1
	MsgPrevote   MsgType = 2
	MsgPrecommit MsgType = 3
	// MsgRoundChange is a seat announcing the round it wants (Stage B). It
	// rides the vote envelope instead of inventing a second one: the shape a
	// receiver needs is (height, round, validator, signature), which is
	// exactly Vote's, and SigningHash domain-separates by Type - so a prevote
	// can never be replayed as a round change. BlockID carries the PREPARED
	// block id when the announcer holds a lock (zero when unlocked); it is
	// evidence for the receiver's judgement, not a vote for that block, which
	// is why VoteSet never tallies this type.
	MsgRoundChange MsgType = 4
)

var (
	ErrBadVoteSignature     = errors.New("consensus: bad vote signature")
	ErrBadProposalSignature = errors.New("consensus: bad proposal signature")
	// ErrBadProposalHeight reports a proposal whose BLOCK HEADER claims a
	// different height than the envelope that carries it. It is a protocol
	// error, not merely an unusable proposal (audit C-1): the chain refuses
	// any block whose header names a position other than the one the
	// committee is deciding, so a proposal in this shape could only reach a
	// polka and a lock on block bytes the chain would reject for certain -
	// parking every member. The envelope/header agreement is checkable
	// without chain state, so the engine refuses it outright.
	ErrBadProposalHeight = errors.New("consensus: proposal's block header height does not match the envelope")
	ErrUnknownMsgType    = errors.New("consensus: unknown message type")
	ErrBadValidatorKey   = errors.New("consensus: validator key cannot derive its address")
	// ErrBadJustification reports a proposal whose claimed ValidRound is not
	// backed by the prevotes it carries: no prevotes at all, prevotes that fail
	// to decode or verify, prevotes for another (height, round), or prevotes
	// that fall short of quorum for the proposal's own block. The engine treats
	// such a proposal as unusable evidence and refuses to prevote it - see
	// Design Decision 11 in docs/plans/2026-10-03-m3-bft-consensus.md.
	ErrBadJustification = errors.New("consensus: proposal's justification does not prove its claimed polka")
)

// Vote is one validator's signed judgement about one (height, round).
//
// An all-zero BlockID is a NIL vote: "this round produced nothing I will
// accept". Nil votes are first-class, not abstentions: they are the honest
// record that a validator had nothing to prevote, and they are what a future
// nil-polka rule would tally. They are NOT what ends a round in this milestone
// (audit C-12): a round with no usable proposer ends when its timer fires, and
// no decision anywhere reads the nil weight - see VoteSet.NilPower.
type Vote struct {
	Type      MsgType
	Height    uint64
	Round     uint32
	BlockID   [32]byte
	Validator []byte // Ed25519 public key
	Sig       []byte
}

// IsNil reports whether this is a nil vote.
func (v *Vote) IsNil() bool { return v.BlockID == ([32]byte{}) }

func (v *Vote) encodeBody() []byte {
	e := types.NewEncoder()
	e.U8(uint8(v.Type))
	e.U64(v.Height)
	e.U32(v.Round)
	e.Fixed32(v.BlockID)
	e.VarBytes(v.Validator)
	return e.Bytes()
}

// SigningHash covers every field that carries meaning, so a validator cannot be
// quoted as having said something it did not.
//
// CHAIN IDENTIFIER: deliberately ABSENT, as audit C-16 records, and deliberately
// not added on this branch. A transaction's signature binds the genesis hash
// (types.Tx.SigningHash, audit S-1), but a vote's does not. Adding it here is a
// second consensus signing-coverage change on a branch that has already taken
// its one coordinated signed-body fork (S-1/S-3): the change would invalidate
// every stored commit certificate and every live peer's vote at once, so it
// belongs in ONE versioned revision alongside the header version field audit
// section 6.3 asks for - not in a networking milestone. The residual risk is
// also low: a block ID is the header hash, and two chains differ in their
// genesis hash, so their state roots - and therefore their block IDs - differ;
// a vote for one chain's block is not a meaningful vote on another genesis.
// When the versioned revision lands, the fix is to add the genesis hash as a
// domain-separated HashParts part exactly as Tx.SigningHash does.
func (v *Vote) SigningHash() [32]byte {
	return crypto.HashParts([]byte("b10coin-vote"), v.encodeBody())
}

func EncodeVote(v *Vote) []byte {
	e := types.NewEncoder()
	e.Raw(v.encodeBody())
	e.VarBytes(v.Sig)
	return e.Bytes()
}

func DecodeVote(b []byte) (*Vote, error) {
	d := types.NewDecoder(b)
	rawType, err := d.U8()
	if err != nil {
		return nil, err
	}
	v := &Vote{Type: MsgType(rawType)}
	switch v.Type {
	case MsgPrevote, MsgPrecommit, MsgRoundChange:
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnknownMsgType, rawType)
	}
	if v.Height, err = d.U64(); err != nil {
		return nil, err
	}
	if v.Round, err = d.U32(); err != nil {
		return nil, err
	}
	if v.BlockID, err = d.Fixed32(); err != nil {
		return nil, err
	}
	// The validator key has EXACTLY one legal width (audit C-17): bounding it
	// here refuses an over-long "key" before the decoder copies it, instead of
	// copying a frame-sized slice for Verify to reject. A SHORT or empty key
	// still decodes, so the tally's own ErrMissingValidatorKey/ErrNotValidator
	// taxonomy is unchanged.
	if v.Validator, err = d.VarBytesMax(ed25519.PublicKeySize); err != nil {
		return nil, err
	}
	// The signature has exactly one legal width too - an Ed25519 signature is
	// 64 bytes and nothing else (audit C-17d, extended here by review F4): an
	// unbounded VarBytes copied a frame-sized slice for Verify to reject. A
	// short or empty signature still decodes, so Verify keeps naming the real
	// problem.
	if v.Sig, err = d.VarBytesMax(ed25519.SignatureSize); err != nil {
		return nil, err
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return v, nil
}

// Verify checks the signature against the validator key carried in the vote.
// Callers must separately check that the key is in the committee.
func (v *Vote) Verify() error {
	if len(v.Validator) == 0 {
		return fmt.Errorf("%w: missing validator key", ErrBadVoteSignature)
	}
	h := v.SigningHash()
	if !crypto.Verify(v.Validator, h[:], v.Sig) {
		return ErrBadVoteSignature
	}
	return nil
}

// Proposal is a block offered for a (height, round) together with its proposer's
// signature over the envelope fields and the block header.
type Proposal struct {
	Height uint64
	Round  uint32
	Block  types.Block

	// ValidRound is the round at which this block reached a polka (2/3 prevotes), or
	// -1 when the proposer knows of none. Justification carries the prevotes proving
	// it. A locked validator prevotes a DIFFERING block only when ValidRound exceeds
	// its own lock round - see Design Decision 11 for why a bare round number is not
	// enough.
	//
	// The engine VERIFIES the evidence rather than trusting the field: an unverified
	// justification would let a proposer assert an unlock that no quorum ever
	// granted. A fresh proposal must set ValidRound to -1 explicitly - the int64
	// zero value 0 CLAIMS a polka at round 0, which the engine would (correctly)
	// refuse as unevidenced.
	ValidRound    int64
	Justification []byte

	Validator []byte // the proposer's Ed25519 public key
	Sig       []byte // over SigningHash(): envelope fields plus Block.Header.SigningHash()
}

// SigningHash covers the envelope's own fields as well as the block header, so a
// valid proposal cannot be re-presented at a different height or round. Hashing
// only the header would leave Height and Round unsigned - the same gap the vote
// encoding closes field by field.
//
// ValidRound and Justification are signed with the rest: a proposer must not be
// quotable as having claimed - or having furnished evidence of - a polka at a
// round it never did.
//
// The chain identifier is absent for the same recorded reason as Vote's (audit
// C-16): this is a second consensus signing-coverage change, deferred to the
// single versioned revision rather than folded into M4. See Vote.SigningHash.
func (p *Proposal) SigningHash() [32]byte {
	e := types.NewEncoder()
	e.U64(p.Height)
	e.U32(p.Round)
	e.Fixed32(p.Block.Header.SigningHash())
	e.I64(p.ValidRound)
	e.VarBytes(p.Justification)
	return crypto.HashParts([]byte("b10coin-proposal"), e.Bytes())
}

func (p *Proposal) Verify() error {
	if len(p.Validator) == 0 {
		return fmt.Errorf("%w: missing proposer key", ErrBadProposalSignature)
	}
	// The envelope's signer is the ROUND's proposer, which onProposal checks
	// against the committee draw. It is deliberately NOT required to be the
	// block header's proposer: the proof-of-lock re-proposal (audit C-2) is a
	// locked proposer offering the block it is locked on - a block proposed
	// possibly by a different validator in an earlier round - with the polka
	// that locked it as justification. Demanding the keys match would make
	// every such re-proposal wire-dead (dropped by every peer exactly here),
	// which is the stall C-2 closes. The BLOCK stays authenticated on its
	// own: the header carries the original proposer's signature, and the
	// chain's validation (the pre-vote seam, then Append) checks that
	// signature before any block content is trusted.
	h := p.SigningHash()
	if !crypto.Verify(p.Validator, h[:], p.Sig) {
		return ErrBadProposalSignature
	}
	return nil
}

// EncodeProposal renders a proposal canonically. The block is length-prefixed so
// the envelope frames it the same way DecodeProposal reads it back.
func EncodeProposal(p *Proposal) []byte {
	e := types.NewEncoder()
	e.U8(uint8(MsgProposal))
	e.U64(p.Height)
	e.U32(p.Round)
	e.VarBytes(p.Block.Encode())
	e.I64(p.ValidRound)
	e.VarBytes(p.Justification)
	e.VarBytes(p.Validator)
	e.VarBytes(p.Sig)
	return e.Bytes()
}

func DecodeProposal(b []byte) (*Proposal, error) {
	d := types.NewDecoder(b)
	rawType, err := d.U8()
	if err != nil {
		return nil, err
	}
	if MsgType(rawType) != MsgProposal {
		return nil, fmt.Errorf("%w: %d", ErrUnknownMsgType, rawType)
	}
	p := &Proposal{}
	if p.Height, err = d.U64(); err != nil {
		return nil, err
	}
	if p.Round, err = d.U32(); err != nil {
		return nil, err
	}
	raw, err := d.VarBytes()
	if err != nil {
		return nil, err
	}
	blk, err := types.DecodeBlock(raw)
	if err != nil {
		return nil, err
	}
	p.Block = *blk
	if p.ValidRound, err = d.I64(); err != nil {
		return nil, err
	}
	if p.Justification, err = d.VarBytes(); err != nil {
		return nil, err
	}
	// The proposer key is an Ed25519 key and nothing else; bound it before the
	// copy, exactly as the vote's key (audit C-17). A short or empty key still
	// decodes so Verify names the real problem.
	if p.Validator, err = d.VarBytesMax(ed25519.PublicKeySize); err != nil {
		return nil, err
	}
	// The signature is bounded as the vote's is (audit C-17d, review F4).
	if p.Sig, err = d.VarBytesMax(ed25519.SignatureSize); err != nil {
		return nil, err
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return p, nil
}

// encodeJustification renders the prevotes that back a proposal's ValidRound as
// a varint count followed by that many length-prefixed encoded votes. The count
// prefix is what makes the sequence self-delimiting: the decoder cannot ask a
// byte slice where it ends, so the element count closes the frame.
//
// It is unexported because only the consensus package currently builds
// justifications: the engine makes fresh proposals (ValidRound -1, none), and a
// future re-proposing engine assembles the polka through this same shape.
// decodeVoteList reads a justification frame back into Votes. It is the
// inverse of encodeJustification, and exists for ONE caller: a restarted
// validator restoring the polka its lock rests on (audit 2026-11-30, F-3). A
// frame with an undecodable element is rejected whole - evidence that is
// partly unreadable is not evidence.
func decodeVoteList(b []byte) ([]*Vote, error) {
	frames := decodeVotes(b)
	if len(frames) == 0 {
		return nil, ErrBadJustification
	}
	out := make([]*Vote, 0, len(frames))
	for _, f := range frames {
		v, err := DecodeVote(f)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func encodeJustification(votes []*Vote) []byte {
	e := types.NewEncoder()
	e.Len(len(votes))
	for _, v := range votes {
		e.VarBytes(EncodeVote(v))
	}
	return e.Bytes()
}

// minJustifiedVoteWireBytes is the smallest number of justification bytes a
// single element can occupy and still decode as a Vote, expressed in the framing
// encodeJustification writes: one length prefix for the element (1), then
// EncodeVote's own minimum - a one-byte type, 8-byte height, 4-byte round,
// 32-byte block ID, the key's length prefix with an empty key (1), and the
// signature's length prefix with an empty signature (1). A shorter element
// cannot decode as a Vote, and verifyJustification rejects the frame outright on
// its first undecodable element (audit N-4's shape, applied here by review F4).
const minJustifiedVoteWireBytes = 1 + (1 + 8 + 4 + 32 + 1) + 1

// decodeVotes reads encodeJustification's wire shape. A short, oversized, or
// non-canonical frame decodes to nil, which verifyJustification then rejects by
// finding no quorum.
//
// The declared count is attacker bytes, bounded by Len only by the bytes
// remaining in the frame, and the OLD code trusted it twice (review F4, the
// consensus twin of audit N-4): `make([][]byte, 0, n)` pre-allocated 24 bytes of
// slice header per remaining frame byte - measured 25,166,408 bytes, 24.0x, on a
// 1 MiB justification whose count had no elements behind it - and the loop ran
// the claimed count of times, so an element-dense frame bought a ~1M-iteration
// walk. Both are reachable from any committee member drawn as the proposer.
//
// The cap is the MINIMUM ELEMENT SIZE, not the frame size: a justification holds
// encoded votes, so it cannot carry more than remaining/minJustifiedVoteWireBytes
// of them, and a larger count names a sequence that verifyJustification would
// reject element by element anyway. Refusing it here therefore rejects no frame
// that could ever form a quorum - it only makes the frame's own bytes, rather
// than the attacker's count, bound the allocation AND the loop. The capacity hint
// is set to the same bound, so the two can never disagree.
func decodeVotes(b []byte) [][]byte {
	d := types.NewDecoder(b)
	n, err := d.Len()
	if err != nil {
		return nil
	}
	if max := d.Remaining() / minJustifiedVoteWireBytes; n > max {
		return nil
	}
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		raw, err := d.VarBytes()
		if err != nil {
			return nil
		}
		out = append(out, raw)
	}
	if err := d.Done(); err != nil {
		return nil
	}
	return out
}
