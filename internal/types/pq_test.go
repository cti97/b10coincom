package types

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cti97/b10coincom/internal/crypto/shrincs"
)

// pqTestKey derives a SHRINCS key for the account tests and returns its
// 48-byte public key and 82-byte secret key.
func pqTestKey(t *testing.T, seed byte) (pub, sk []byte) {
	t.Helper()
	s := bytes.Repeat([]byte{seed}, shrincs.SeedSize)
	sk, pub, err := shrincs.Keygen(s, shrincs.ShapeBalanced, 1)
	if err != nil {
		t.Fatal(err)
	}
	return pub, sk
}

func pqSignedTransfer(t *testing.T, pub, sk []byte, nonce, amount, fee uint64) *Tx {
	t.Helper()
	tx := &Tx{
		Type:   TxTransfer,
		From:   AddressFromPub(pub),
		PubKey: pub,
		Nonce:  nonce,
		Fee:    fee,
		To:     AddressFromPub(bytes.Repeat([]byte{0xAA}, 32)),
		Amount: amount,
	}
	h := tx.SigningHash(testChain())
	sig, err := shrincs.SignStateless(h[:], []byte(PQTxContext), sk, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.Sig = sig
	return tx
}

// TestSHRINCSAccountTransactionVerifies exercises the opt-in post-quantum
// account path through the ordinary transaction envelope: a 48-byte key, a
// 5,777-byte stateless signature, the same body encoding and the same chain
// binding as every Ed25519 transfer.
func TestSHRINCSAccountTransactionVerifies(t *testing.T) {
	pub, sk := pqTestKey(t, 0x11)
	tx := pqSignedTransfer(t, pub, sk, 3, 1234, 2)
	if len(tx.PubKey) != shrincs.PublicKeySize || len(tx.Sig) != shrincs.StatelessSignatureSize {
		t.Fatalf("key %d bytes, sig %d bytes", len(tx.PubKey), len(tx.Sig))
	}
	if err := tx.VerifySignature(testChain()); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	// Canonical encoding was already variable-width; a PQ transaction must
	// round-trip without losing a byte of the larger key or signature.
	got, err := DecodeTx(tx.Encode())
	if err != nil {
		t.Fatalf("DecodeTx: %v", err)
	}
	if !bytes.Equal(got.PubKey, tx.PubKey) || !bytes.Equal(got.Sig, tx.Sig) {
		t.Fatal("round trip lost PQ key or signature bytes")
	}
	if got.ID() != tx.ID() {
		t.Fatal("round trip changed the PQ transaction ID")
	}
	// Deterministic stateless SHRINCS signing gives one ID per body, the
	// property Tx.ID's comment relies on to stop ID-spamming one body.
	again := pqSignedTransfer(t, pub, sk, 3, 1234, 2)
	if again.ID() != tx.ID() {
		t.Fatal("two deterministic signatures of one body produced different IDs")
	}

	// Tampering and chain binding, exactly as for Ed25519.
	bad := *tx
	bad.Sig = append([]byte(nil), tx.Sig...)
	bad.Sig[100] ^= 1
	if err := bad.VerifySignature(testChain()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("tampered signature: %v, want ErrBadSignature", err)
	}
	otherChain := testChain()
	otherChain[0] ^= 1
	if err := tx.VerifySignature(otherChain); !errors.Is(err, ErrBadSignature) {
		t.Errorf("replayed on another chain: %v, want ErrBadSignature", err)
	}
	if err := tx.VerifySignature(testChain()); err != nil {
		t.Fatalf("replay check mutated nothing, but original now fails: %v", err)
	}
}

// TestStatefulSHRINCSSignatureIsRefusedOnChain: the verifier accepts a SHRINCS
// stateful signature, but a transaction must not. Stateful SHRINCS is safe
// only while its signer never reuses a state; nothing in a transaction can
// prove that, and a few reuses under one leaf reveal the key.
func TestStatefulSHRINCSSignatureIsRefusedOnChain(t *testing.T) {
	pub, sk := pqTestKey(t, 0x22)
	tx := pqSignedTransfer(t, pub, sk, 0, 10, 1)
	h := tx.SigningHash(testChain())
	stateful, err := shrincs.SignStateful(h[:], []byte(PQTxContext), sk, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !shrincs.Verify(h[:], stateful, []byte(PQTxContext), pub) {
		t.Fatal("fixture: the stateful signature does not verify under the SHRINCS verifier")
	}
	tx.Sig = stateful
	if err := tx.VerifySignature(testChain()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("stateful signature: %v, want ErrBadSignature", err)
	}
}

// TestWrongSignatureSchemeOrKeyLengthIsRefused: the scheme is selected by key
// length and never by trying both. An Ed25519 key cannot carry a SHRINCS
// signature, a SHRINCS key cannot carry Ed25519's 64-byte signature, and a
// length that names no scheme is refused before any cryptographic work.
func TestWrongSignatureSchemeOrKeyLengthIsRefused(t *testing.T) {
	pqPub, pqSK := pqTestKey(t, 0x33)
	pq := pqSignedTransfer(t, pqPub, pqSK, 0, 5, 1)
	ed := signedTransferWithFee(t, 0, 5, 1)

	cross := *pq
	cross.Sig = ed.Sig
	if err := cross.VerifySignature(testChain()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("SHRINCS key with Ed25519 signature: %v, want ErrBadSignature", err)
	}
	cross = *ed
	cross.Sig = pq.Sig
	if err := cross.VerifySignature(testChain()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("Ed25519 key with SHRINCS signature: %v, want ErrBadSignature", err)
	}
	weird := *ed
	weird.PubKey = bytes.Repeat([]byte{1}, 47)
	weird.From = AddressFromPub(weird.PubKey)
	if err := weird.VerifySignature(testChain()); !errors.Is(err, ErrBadSignature) {
		t.Errorf("47-byte key: %v, want ErrBadSignature", err)
	}
	if IsValidatorKey(pqPub) || !IsValidatorKey(ed.PubKey) {
		t.Error("IsValidatorKey must accept 32-byte Ed25519 only")
	}
}
