package state

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cti97/b10coincom/internal/crypto/shrincs"
	"github.com/cti97/b10coincom/internal/types"
)

// pqStateKey derives a post-quantum account key and signs tx through the
// ordinary transaction domain, exactly as a wallet does.
func pqStateKey(t *testing.T, seed byte) (types.Address, []byte, []byte) {
	t.Helper()
	sk, pub, err := shrincs.Keygen(bytes.Repeat([]byte{seed}, shrincs.SeedSize), shrincs.ShapeBalanced, 1)
	if err != nil {
		t.Fatal(err)
	}
	return types.AddressFromPub(pub), pub, sk
}

func pqStateSign(t *testing.T, tx *types.Tx, sk []byte) {
	t.Helper()
	h := tx.SigningHash(testChain())
	sig, err := shrincs.SignStateless(h[:], []byte(types.PQTxContext), sk, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.Sig = sig
}

// TestPostQuantumAccountCanTransferButCannotBond pins the boundary of the
// post-quantum account feature at the state machine. A 48-byte SHRINCS account
// can be funded and can spend through TxTransfer; a TxBond from it is refused
// with ErrValidatorKeyNotEd25519, because a bond seats tx.PubKey in the
// committee and every consensus vote, proposal and checkpoint is Ed25519.
func TestPostQuantumAccountCanTransferButCannotBond(t *testing.T) {
	s := NewWithParams(stakingParams())
	from, pub, sk := pqStateKey(t, 0x51)
	to, _, _ := keypair(t)
	const amount = uint64(12_345)
	s.Set(from, Account{Balance: minStakeSparks + 100})

	// A transfer out of the PQ account applies and pays the fee.
	tr := &types.Tx{Type: types.TxTransfer, From: from, PubKey: pub, Nonce: 0, Fee: 1, To: to, Amount: amount}
	pqStateSign(t, tr, sk)
	if err := s.ApplyTx(tr); err != nil {
		t.Fatalf("PQ transfer: %v", err)
	}
	if got := s.Get(to).Balance; got != amount {
		t.Errorf("recipient balance = %d, want %d", got, amount)
	}
	if got := s.Get(from); got.Balance != minStakeSparks+100-amount-1 || got.Nonce != 1 {
		t.Errorf("sender after transfer = %+v", got)
	}

	// A bond from the same funded PQ account is refused for the key scheme,
	// even though its signature, nonce, fee and balance are all valid.
	before := s.Root()
	bond := &types.Tx{Type: types.TxBond, From: from, PubKey: pub, Nonce: 1, Fee: 1, Amount: minStakeSparks}
	pqStateSign(t, bond, sk)
	if err := bond.VerifySignature(testChain()); err != nil {
		t.Fatalf("fixture: PQ bond signature must be valid before the state refuses its key scheme: %v", err)
	}
	if err := s.ApplyTx(bond); !errors.Is(err, ErrValidatorKeyNotEd25519) {
		t.Fatalf("PQ bond: err = %v, want ErrValidatorKeyNotEd25519", err)
	}
	if s.Root() != before || s.Bonded(from) != 0 {
		t.Error("refused PQ bond changed state or created a bond")
	}
}

// TestEd25519AccountStillBonds guards the other side of the boundary: the rule
// is "validator keys are Ed25519", not "no bonds after the PQ change".
func TestEd25519AccountStillBonds(t *testing.T) {
	s := NewWithParams(stakingParams())
	addr, pub, priv := keypair(t)
	s.Set(addr, Account{Balance: minStakeSparks + 1})
	if err := s.ApplyTx(bondTx(t, pub, priv, addr, 0, minStakeSparks, 1)); err != nil {
		t.Fatalf("Ed25519 bond: %v", err)
	}
	if got := s.Bonded(addr); got != minStakeSparks {
		t.Fatalf("bonded = %d, want %d", got, minStakeSparks)
	}
}
