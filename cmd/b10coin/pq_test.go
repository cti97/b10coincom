package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cti97/b10coincom/internal/crypto/shrincs"
	"github.com/cti97/b10coincom/internal/genesis"
	"github.com/cti97/b10coincom/internal/keystore"
	"github.com/cti97/b10coincom/internal/types"
)

// TestSendWithAPostQuantumAccountKey drives the ordinary send verb with a
// SHRINCS account key: the CLI loads it, derives the address from the 48-byte
// key, signs the SAME printed transaction through the one submit path, and the
// posted bytes verify as a stateless SHRINCS transaction.
func TestSendWithAPostQuantumAccountKey(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "pq.key")
	_, key, err := keystore.GeneratePQ(keyPath)
	if err != nil {
		t.Fatalf("GeneratePQ: %v", err)
	}
	from := types.AddressFromPub(key.PublicKey)
	toPub, _ := genesis.DevAccountKey(1)
	to := types.AddressFromPub(toPub)
	gh := genesis.Devnet().Hash()
	stub := newStakingStub(t, gh, stakingAccount{Address: from.String(), Balance: 5 * genesis.SparksPerB10, Nonce: 2})

	var runErr error
	out := captureStdout(t, func() {
		runErr = cmdSend([]string{"--node", stub.url, "--key", keyPath, "--to", to.String(), "--amount", "0.5", "--yes"})
	})
	if runErr != nil {
		t.Fatalf("cmdSend with PQ key: %v\n%s", runErr, out)
	}
	tx := stub.posted()
	if tx == nil {
		t.Fatal("cmdSend posted no transaction")
	}
	if tx.From != from || !bytes.Equal(tx.PubKey, key.PublicKey) {
		t.Fatalf("From/PubKey do not match the PQ key file: from %s, pub %x", tx.From, tx.PubKey)
	}
	if len(tx.Sig) != shrincs.StatelessSignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(tx.Sig), shrincs.StatelessSignatureSize)
	}
	if err := tx.VerifySignature(gh); err != nil {
		t.Fatalf("posted PQ transaction does not verify: %v", err)
	}
	h := tx.SigningHash(gh)
	if !shrincs.VerifyStateless(h[:], tx.Sig, []byte(types.PQTxContext), key.PublicKey) {
		t.Fatal("signature does not verify under the SHRINCS transaction context")
	}
	if tx.Amount != 50_000_000 || tx.Fee != 1 || tx.Nonce != 2 {
		t.Errorf("amount/fee/nonce = %d/%d/%d, want 50000000/1/2", tx.Amount, tx.Fee, tx.Nonce)
	}
	if _, err := keystore.Load(keyPath); !errors.Is(err, keystore.ErrWrongScheme) {
		t.Errorf("validator Load of a PQ key: %v, want ErrWrongScheme", err)
	}
}

// TestStakeWithAPostQuantumAccountKeyIsRefusedBeforeSigning: a PQ account can
// spend, but a bond seats its key in the Ed25519 consensus committee. The CLI
// refuses before signing or posting, and says why.
func TestStakeWithAPostQuantumAccountKeyIsRefusedBeforeSigning(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "pq.key")
	_, key, err := keystore.GeneratePQ(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	from := types.AddressFromPub(key.PublicKey)
	stub := newStakingStub(t, genesis.Devnet().Hash(), stakingAccount{
		Address: from.String(), Balance: 2_000 * genesis.SparksPerB10, Nonce: 0,
	})
	err = cmdStake([]string{"--node", stub.url, "--key", keyPath, "--amount", "1000", "--yes"})
	if err == nil || !strings.Contains(err.Error(), "post-quantum account key") {
		t.Fatalf("cmdStake with PQ key: err = %v, want a refusal naming the post-quantum account key", err)
	}
	stub.mu.Lock()
	posted := len(stub.posts)
	stub.mu.Unlock()
	if posted != 0 {
		t.Fatalf("a refused stake still posted %d transaction(s)", posted)
	}
}

// TestKeygenSHRINCSScheme creates a post-quantum account key through the CLI
// and checks it loads and prints the scheme and address.
func TestKeygenSHRINCSScheme(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "pq.key")
	out := captureStdout(t, func() {
		if err := cmdKeygen([]string{"--out", keyPath, "--scheme", "shrincs"}); err != nil {
			t.Fatalf("keygen --scheme shrincs: %v", err)
		}
	})
	key, err := keystore.LoadAny(keyPath)
	if err != nil {
		t.Fatalf("LoadAny: %v", err)
	}
	if key.Scheme != keystore.SchemeSHRINCS {
		t.Fatalf("scheme = %q, want shrincs", key.Scheme)
	}
	if !strings.Contains(out, "scheme       shrincs") || !strings.Contains(out, types.AddressFromPub(key.PublicKey).String()) {
		t.Errorf("keygen output lacks scheme or address:\n%s", out)
	}
	if !strings.Contains(out, "cannot be a validator seat") {
		t.Errorf("keygen output does not state the staking limit:\n%s", out)
	}
	if err := cmdKeygen([]string{"--out", filepath.Join(t.TempDir(), "x.key"), "--scheme", "rsa"}); err == nil {
		t.Error("keygen accepted an unknown scheme")
	}
}
