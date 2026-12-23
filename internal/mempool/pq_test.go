package mempool

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cti97/b10coincom/internal/crypto/shrincs"
	"github.com/cti97/b10coincom/internal/state"
	"github.com/cti97/b10coincom/internal/types"
)

// TestMempoolRefusesABondFromAPostQuantumAccount: the pool mirrors the
// state's validator-key rule at admission, so a PQ bond is refused with the
// same sentence instead of taking a slot and failing in a block. A transfer
// from the same key is still admitted.
func TestMempoolRefusesABondFromAPostQuantumAccount(t *testing.T) {
	st := stakeState()
	sk, pub, err := shrincs.Keygen(bytes.Repeat([]byte{0x61}, shrincs.SeedSize), shrincs.ShapeBalanced, 1)
	if err != nil {
		t.Fatal(err)
	}
	addr := types.AddressFromPub(pub)
	st.Set(addr, state.Account{Balance: 10_000})
	m := newTestPool(t, 100, st, 0)

	sign := func(tx *types.Tx) {
		t.Helper()
		h := tx.SigningHash(testChain())
		sig, err := shrincs.SignStateless(h[:], []byte(types.PQTxContext), sk, nil)
		if err != nil {
			t.Fatal(err)
		}
		tx.Sig = sig
	}
	bond := types.Tx{Type: types.TxBond, From: addr, PubKey: pub, Nonce: 0, Fee: 1, Amount: 1_000}
	sign(&bond)
	if err := m.Add([]types.Tx{bond})[0]; !errors.Is(err, state.ErrValidatorKeyNotEd25519) {
		t.Fatalf("PQ Bond admission: err = %v, want state.ErrValidatorKeyNotEd25519", err)
	}
	if m.Len() != 0 {
		t.Fatalf("refused PQ Bond left %d entries in the pool", m.Len())
	}

	to := newTestKey(t).addr
	transfer := types.Tx{Type: types.TxTransfer, From: addr, PubKey: pub, Nonce: 0, Fee: 1, To: to, Amount: 10}
	sign(&transfer)
	mustAdd(t, m, transfer)
}
