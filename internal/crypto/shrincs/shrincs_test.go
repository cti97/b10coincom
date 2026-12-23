package shrincs

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// TestPublishedVectors runs every published SHRINCS 0.2.0 verifier vector,
// including the invalid ones that plant a single missing check or a
// wrong-length field. The vectors come from notes/000011-bitcoin-upgrade/
// scripts/vectors in anthropics/crypto-notes (see testdata/README.md).
func TestPublishedVectors(t *testing.T) {
	for _, tc := range []struct {
		file               string
		valid, invalidWant int
	}{
		{"testdata/verify.csv", 66, 90},
		{"testdata/verify_long.csv", 2, 8},
	} {
		t.Run(tc.file, func(t *testing.T) {
			f, err := os.Open(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			r := csv.NewReader(f)
			r.FieldsPerRecord = -1
			recs, err := r.ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) < 2 || recs[0][0] != "pubkey" {
				t.Fatalf("unexpected header: %v", recs[0])
			}
			valid, invalid := 0, 0
			for i, rec := range recs[1:] {
				if len(rec) != 6 {
					t.Fatalf("row %d: %d fields, want 6", i+2, len(rec))
				}
				pub := mustHex(t, rec[0])
				msg := mustHex(t, rec[1])
				ctx := mustHex(t, rec[2])
				sig := mustHex(t, rec[3])
				want := rec[4] == "TRUE"
				if want {
					valid++
				} else {
					invalid++
				}
				if got := Verify(msg, sig, ctx, pub); got != want {
					t.Errorf("row %d (%s): Verify = %v, want %v", i+2, rec[5], got, want)
				}
				// VerifyStateless must accept every valid stateless vector and
				// refuse every stateful one, including ones Verify accepts.
				gotStateless := VerifyStateless(msg, sig, ctx, pub)
				wantStateless := want && len(sig) == StatelessSignatureSize && len(sig) > 0 && sig[0] == StatelessHeight
				if gotStateless != wantStateless {
					t.Errorf("row %d (%s): VerifyStateless = %v, want %v", i+2, rec[5], gotStateless, wantStateless)
				}
			}
			if valid != tc.valid || invalid != tc.invalidWant {
				t.Errorf("vectors: %d valid, %d invalid, want %d and %d", valid, invalid, tc.valid, tc.invalidWant)
			}
		})
	}
}

type referenceCase struct {
	Name      string `json:"name"`
	Seed      string `json:"seed"`
	Shape     byte   `json:"shape"`
	Depth     byte   `json:"depth"`
	Message   string `json:"message"`
	Ctx       string `json:"ctx"`
	SK        string `json:"sk"`
	PK        string `json:"pk"`
	OptRand   string `json:"optrand"`
	Stateless string `json:"stateless"`
	Stateful  []struct {
		State uint64 `json:"state"`
		Sig   string `json:"sig"`
	} `json:"stateful"`
}

// TestReferenceSigner checks key generation and both signing modes byte for
// byte against outputs produced by the reference implementation in
// anthropics/crypto-notes. A verifier-only port could pass the published
// vectors while deriving different roots or deterministic nonces; this test
// pins the signer too.
func TestReferenceSigner(t *testing.T) {
	raw, err := os.ReadFile("testdata/reference_sign.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []referenceCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 4 {
		t.Fatalf("got %d reference cases, want 4", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			seed := mustHex(t, c.Seed)
			sk, pk, err := Keygen(seed, c.Shape, c.Depth)
			if err != nil {
				t.Fatalf("Keygen: %v", err)
			}
			if !bytes.Equal(sk, mustHex(t, c.SK)) {
				t.Errorf("secret key differs from reference:\n got %x\nwant %s", sk, c.SK)
			}
			if !bytes.Equal(pk, mustHex(t, c.PK)) {
				t.Errorf("public key differs from reference:\n got %x\nwant %s", pk, c.PK)
			}
			if !bytes.Equal(PublicKeyFromSecretKey(sk), pk) {
				t.Error("PublicKeyFromSecretKey disagrees with Keygen")
			}
			msg, ctx := mustHex(t, c.Message), mustHex(t, c.Ctx)
			var optRand []byte
			if c.OptRand != "" {
				optRand = mustHex(t, c.OptRand)
			}
			st, err := SignStateless(msg, ctx, sk, optRand)
			if err != nil {
				t.Fatalf("SignStateless: %v", err)
			}
			if !bytes.Equal(st, mustHex(t, c.Stateless)) {
				t.Error("deterministic stateless signature differs from reference")
			}
			if !VerifyStateless(msg, st, ctx, pk) {
				t.Error("own stateless signature does not verify")
			}
			if got, err := SignStateful(msg, ctx, sk, 0); err != nil {
				t.Fatalf("SignStateful: %v", err)
			} else if !Verify(msg, got, ctx, pk) {
				t.Error("own stateful signature does not verify")
			}
			// A non-nil opt_rand that differs from pk_seed must change R and
			// so the stateless signature. (The randomized reference case is
			// compared byte for byte above.)
			for _, sc := range c.Stateful {
				sig, err := SignStateful(msg, ctx, sk, sc.State)
				if err != nil {
					t.Fatalf("SignStateful(%d): %v", sc.State, err)
				}
				if !bytes.Equal(sig, mustHex(t, sc.Sig)) {
					t.Errorf("stateful signature for state %d differs from reference", sc.State)
				}
				if !Verify(msg, sig, ctx, pk) {
					t.Errorf("own stateful signature for state %d does not verify", sc.State)
				}
				if VerifyStateless(msg, sig, ctx, pk) {
					t.Errorf("VerifyStateless accepted stateful signature for state %d", sc.State)
				}
			}
		})
	}
}

func TestKeygenRejectsBadInput(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, SeedSize)
	if _, _, err := Keygen(seed[:47], ShapeBalanced, 1); err != ErrBadSeed {
		t.Errorf("short seed: %v, want ErrBadSeed", err)
	}
	for _, tc := range []struct {
		shape, depth byte
	}{
		{2, 1}, {ShapeBalanced, 0}, {ShapeUnbalanced, 0},
		{ShapeBalanced, 65},
	} {
		if _, _, err := Keygen(seed, tc.shape, tc.depth); err != ErrBadSeed {
			t.Errorf("shape %d depth %d: %v, want ErrBadSeed", tc.shape, tc.depth, err)
		}
	}
}

func TestStatefulExhaustion(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, SeedSize)
	sk, pk, err := Keygen(seed, ShapeBalanced, 2)
	if err != nil {
		t.Fatal(err)
	}
	// A depth-2 balanced tree has states 0..3 only.
	for state := uint64(0); state < 4; state++ {
		sig, err := SignStateful([]byte("m"), nil, sk, state)
		if err != nil {
			t.Fatalf("state %d: %v", state, err)
		}
		if !Verify([]byte("m"), sig, nil, pk) {
			t.Fatalf("state %d does not verify", state)
		}
	}
	if _, err := SignStateful([]byte("m"), nil, sk, 4); err != ErrNoState {
		t.Errorf("state 4: %v, want ErrNoState", err)
	}
}

func TestSignerRejectsBadInput(t *testing.T) {
	seed := bytes.Repeat([]byte{3}, SeedSize)
	sk, pk, err := Keygen(seed, ShapeBalanced, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignStateless([]byte("m"), nil, sk[:81], nil); err != ErrBadKey {
		t.Errorf("short secret key: %v, want ErrBadKey", err)
	}
	if _, err := SignStateless([]byte("m"), make([]byte, 256), sk, nil); err == nil {
		t.Error("256-byte context was accepted")
	}
	sig, err := SignStateless([]byte("m"), nil, sk, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Tampering with each region of a valid signature must make verification
	// fail rather than panic or accept.
	for _, at := range []int{0, 1, 16, 17, wordSize + 1, 16 + forsSignatureSize, len(sig) - 1} {
		bad := append([]byte(nil), sig...)
		bad[at] ^= 0x01
		if Verify([]byte("m"), bad, nil, pk) {
			t.Errorf("tampered byte %d verified", at)
		}
	}
	// Wrong message, context, public key and truncated/garbage signatures.
	if Verify([]byte("other"), sig, nil, pk) {
		t.Error("signature verified for a different message")
	}
	if Verify([]byte("m"), sig, []byte("ctx"), pk) {
		t.Error("signature verified for a different context")
	}
	wrongPK := append([]byte(nil), pk...)
	wrongPK[0] ^= 1
	if Verify([]byte("m"), sig, nil, wrongPK) {
		t.Error("signature verified under a different public key")
	}
	for _, n := range []int{0, 1, len(sig) - 1} {
		if Verify([]byte("m"), sig[:n], nil, pk) {
			t.Errorf("%d-byte signature verified", n)
		}
		if VerifyStateless([]byte("m"), sig[:n], nil, pk) {
			t.Errorf("%d-byte signature accepted by VerifyStateless", n)
		}
	}
	if Verify([]byte("m"), sig, nil, pk[:47]) {
		t.Error("47-byte public key verified")
	}
	if Verify([]byte("m"), sig, make([]byte, 256), pk) {
		t.Error("256-byte context verified")
	}
}

func benchFixture(tb testing.TB) (sk, pk, msg, ctx, sig []byte) {
	tb.Helper()
	seed := bytes.Repeat([]byte{0x42}, SeedSize)
	var err error
	sk, pk, err = Keygen(seed, ShapeBalanced, 1)
	if err != nil {
		tb.Fatal(err)
	}
	msg, ctx = []byte("bench message"), []byte("b10coin-shrincs-tx-v1")
	sig, err = SignStateless(msg, ctx, sk, nil)
	if err != nil {
		tb.Fatal(err)
	}
	return
}

func BenchmarkSignStateless(b *testing.B) {
	_, _, msg, ctx, _ := benchFixture(b)
	sk, _, _, _, _ := benchFixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SignStateless(msg, ctx, sk, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyStateless(b *testing.B) {
	_, pk, msg, ctx, sig := benchFixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyStateless(msg, sig, ctx, pk) {
			b.Fatal("valid signature rejected")
		}
	}
}

func BenchmarkKeygenAccount(b *testing.B) {
	seed := bytes.Repeat([]byte{0x42}, SeedSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Keygen(seed, ShapeBalanced, 1); err != nil {
			b.Fatal(err)
		}
	}
}
