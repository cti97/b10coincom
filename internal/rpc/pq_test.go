package rpc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cti97/b10coincom/internal/crypto/shrincs"
	"github.com/cti97/b10coincom/internal/genesis"
	"github.com/cti97/b10coincom/internal/types"
)

// TestTxEndpointAcceptsAPostQuantumTransfer pins the /tx body bound against
// the real shape of a SHRINCS transaction: its hex body (~11.8 KiB) is larger
// than the old 4096-byte limit, so a bound that drifted back would turn every
// PQ send into a 413. The endpoint must decode, verify and queue it.
func TestTxEndpointAcceptsAPostQuantumTransfer(t *testing.T) {
	_, ts := testServer(t)
	sk, pub, err := shrincs.Keygen(bytes.Repeat([]byte{0x71}, shrincs.SeedSize), shrincs.ShapeBalanced, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPub, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gh := genesis.Devnet().Hash()
	tx := &types.Tx{
		Type:   types.TxTransfer,
		From:   types.AddressFromPub(pub),
		PubKey: pub,
		Nonce:  0,
		Fee:    1,
		To:     types.AddressFromPub(otherPub),
		Amount: 1,
	}
	h := tx.SigningHash(gh)
	sig, err := shrincs.SignStateless(h[:], []byte(types.PQTxContext), sk, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.Sig = sig

	enc := hex.EncodeToString(tx.Encode())
	if len(enc) <= 4096 {
		t.Fatalf("fixture hex body is %d bytes; it must exceed the old 4096-byte bound to exercise the increase", len(enc))
	}
	if len(enc) > maxTxBodyBytes {
		t.Fatalf("fixture hex body is %d bytes, above the %d-byte bound", len(enc), maxTxBodyBytes)
	}
	resp, err := http.Post(ts.URL+"/tx", "text/plain", strings.NewReader(enc))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		buf := make([]byte, 512)
		n, _ := resp.Body.Read(buf)
		t.Fatalf("POST /tx of a PQ transfer = %d, body = %s", resp.StatusCode, buf[:n])
	}

	status, err := http.Get(ts.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	defer status.Body.Close()
	var st struct {
		Mempool int `json:"mempool"`
	}
	if err := json.NewDecoder(status.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Mempool != 1 {
		t.Fatalf("mempool size after admitting the PQ transfer = %d, want 1", st.Mempool)
	}
}
