package keystore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cti97/b10coincom/internal/crypto/shrincs"
	"github.com/cti97/b10coincom/internal/types"
)

func TestGeneratePQRoundTripsAndSignsStatelessSHRINCS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pq.key")
	f, made, err := GeneratePQ(path)
	if err != nil {
		t.Fatalf("GeneratePQ: %v", err)
	}
	if f.Scheme != SchemeSHRINCS || made.Scheme != SchemeSHRINCS {
		t.Fatalf("scheme = %q / %q, want %q", f.Scheme, made.Scheme, SchemeSHRINCS)
	}
	if len(made.PrivateKey) != shrincs.SecretKeySize || len(made.PublicKey) != shrincs.PublicKeySize {
		t.Fatalf("key sizes %d/%d, want %d/%d", len(made.PrivateKey), len(made.PublicKey), shrincs.SecretKeySize, shrincs.PublicKeySize)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil {
			t.Fatal(err)
		} else if info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode %04o, want 0600", info.Mode().Perm())
		}
	}
	loaded, err := LoadAny(path)
	if err != nil {
		t.Fatalf("LoadAny: %v", err)
	}
	if !bytes.Equal(loaded.PrivateKey, made.PrivateKey) || !bytes.Equal(loaded.PublicKey, made.PublicKey) {
		t.Fatal("LoadAny returned different key material than GeneratePQ wrote")
	}

	// The loaded key signs a transaction hash under the chain's SHRINCS
	// context, and the signature verifies as a stateless SHRINCS signature.
	h := bytes.Repeat([]byte{0x5A}, 32)
	sig, err := loaded.SignTxHash(h)
	if err != nil {
		t.Fatalf("SignTxHash: %v", err)
	}
	if len(sig) != shrincs.StatelessSignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(sig), shrincs.StatelessSignatureSize)
	}
	if !shrincs.VerifyStateless(h, sig, []byte(types.PQTxContext), loaded.PublicKey) {
		t.Fatal("SignTxHash output does not verify under the transaction context")
	}
	if shrincs.VerifyStateless(h, sig, nil, loaded.PublicKey) {
		t.Fatal("signature verified under the empty context: context domain separation is lost")
	}
	again, err := loaded.SignTxHash(h)
	if err != nil {
		t.Fatalf("SignTxHash (again): %v", err)
	}
	if !bytes.Equal(sig, again) {
		t.Fatal("SignTxHash is not deterministic for a stateless SHRINCS account")
	}

	// A post-quantum key is not a validator key: the validator-only Load
	// refuses it by scheme rather than misreading it as Ed25519.
	if _, err := Load(path); !errors.Is(err, ErrWrongScheme) {
		t.Fatalf("Load(PQ file): %v, want ErrWrongScheme", err)
	}
	// A second GeneratePQ must not overwrite the file.
	if _, _, err := GeneratePQ(path); !errors.Is(err, ErrExists) {
		t.Fatalf("second GeneratePQ: %v, want ErrExists", err)
	}
}

func TestLoadAnyRefusesTamperedSHRINCSKeyFile(t *testing.T) {
	write := func(t *testing.T, f File) string {
		t.Helper()
		raw, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "pq.key")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	_, made, err := GeneratePQ(filepath.Join(t.TempDir(), "orig.key"))
	if err != nil {
		t.Fatal(err)
	}
	good := func() File {
		return File{Version: FileVersion, Scheme: SchemeSHRINCS, PrivateKey: hex.EncodeToString(made.PrivateKey), PublicKey: hex.EncodeToString(made.PublicKey)}
	}

	t.Run("public half disagrees with secret seed", func(t *testing.T) {
		f := good()
		pub := append([]byte(nil), made.PublicKey...)
		pub[0] ^= 1
		f.PublicKey = hex.EncodeToString(pub)
		if _, err := LoadAny(write(t, f)); !errors.Is(err, ErrBadKeyFile) {
			t.Fatalf("err = %v, want ErrBadKeyFile", err)
		}
	})
	t.Run("root does not derive from seed", func(t *testing.T) {
		f := good()
		sk := append([]byte(nil), made.PrivateKey...)
		sk[70] ^= 1 // inside the stateful root, not a seed word
		f.PrivateKey = hex.EncodeToString(sk)
		if _, err := LoadAny(write(t, f)); !errors.Is(err, ErrBadKeyFile) {
			t.Fatalf("err = %v, want ErrBadKeyFile", err)
		}
	})
	t.Run("wrong tree structure", func(t *testing.T) {
		f := good()
		sk := append([]byte(nil), made.PrivateKey...)
		sk[64] = shrincs.ShapeUnbalanced
		f.PrivateKey = hex.EncodeToString(sk)
		if _, err := LoadAny(write(t, f)); !errors.Is(err, ErrBadKeyFile) {
			t.Fatalf("err = %v, want ErrBadKeyFile", err)
		}
	})
	t.Run("unknown scheme", func(t *testing.T) {
		f := good()
		f.Scheme = "rsa"
		if _, err := LoadAny(write(t, f)); !errors.Is(err, ErrBadKeyFile) {
			t.Fatalf("err = %v, want ErrBadKeyFile", err)
		}
	})
	t.Run("group-readable PQ file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no Unix permission bits on Windows")
		}
		path := write(t, good())
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAny(path); !errors.Is(err, ErrBadPermissions) {
			t.Fatalf("err = %v, want ErrBadPermissions", err)
		}
	})
}

// TestAFileWithoutASchemeIsStillAnEd25519Key keeps every pre-PQ key file
// readable: the scheme field is additive and absent means Ed25519.
func TestAFileWithoutASchemeIsStillAnEd25519Key(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(File{Version: FileVersion, PrivateKey: hex.EncodeToString(priv), PublicKey: hex.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"scheme"`) {
		t.Fatal("fixture should omit scheme")
	}
	path := filepath.Join(t.TempDir(), "old.key")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAny(path)
	if err != nil {
		t.Fatalf("LoadAny: %v", err)
	}
	if loaded.Scheme != SchemeEd25519 || !bytes.Equal(loaded.PublicKey, pub) {
		t.Fatalf("old key loaded as scheme %q", loaded.Scheme)
	}
	// Its SignTxHash is byte-identical to plain Ed25519 signing, so no
	// pre-existing transaction changes.
	h := bytes.Repeat([]byte{0x77}, 32)
	got, err := loaded.SignTxHash(h)
	if err != nil {
		t.Fatalf("SignTxHash: %v", err)
	}
	if want := ed25519.Sign(priv, h); !bytes.Equal(got, want) {
		t.Fatal("Ed25519 SignTxHash differs from ed25519.Sign")
	}
}
