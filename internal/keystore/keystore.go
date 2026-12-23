// Package keystore reads and writes the operator key file: the one file that
// holds a validator's Ed25519 private key.
//
// Until the audit's A-1 fix nothing on disk held key material: every seat of
// the networked fixture committee derived its private key from the public
// seed "b10coin-simnet-validator" plus the seat number, so anyone with the
// repository could sign as any validator. This package is the minimum that
// changes: operators generate REAL keys (`b10coin keygen`), the key lands in
// a file with owner-only permissions, the file refuses to be overwritten
// (regenerating over a live validator's key would silently fork its identity),
// and loading re-derives the public key to refuse a file whose two halves
// disagree.
//
// The file format is deliberately boring JSON (versioned, hex key material):
// an operator can inspect it with any tool, and the version field gives a
// future format change an explicit rejection path instead of silent misuse.
package keystore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cti97/b10coincom/internal/crypto"
	"github.com/cti97/b10coincom/internal/crypto/shrincs"
	"github.com/cti97/b10coincom/internal/types"
)

// FileVersion is the only key-file version this build reads or writes.
const FileVersion = 1

// Scheme names in a key file. A file written before schemes existed has no
// "scheme" field and is an Ed25519 key. Ed25519 keys sign validator votes and
// everyday accounts; SHRINCS keys are post-quantum ACCOUNT keys (stateless
// SHRINCS 0.2.0, about 5.8 kB per signature) and purposefully cannot be
// validator keys or bonds: consensus votes are fixed Ed25519 messages.
const (
	SchemeEd25519 = "ed25519"
	SchemeSHRINCS = "shrincs"
)

// pqShape and pqDepth are the stateful-tree structure of a SHRINCS key file.
// Account keys sign only in the stateless mode, so the stateful root is never
// used; this is the smallest legal tree, which keeps the import re-derivation
// cheap. The depth is not an account signature counter.
const (
	pqShape = shrincs.ShapeBalanced
	pqDepth = byte(1)
)

var (
	// ErrExists reports that Generate refused to overwrite an existing key
	// file. Overwriting is never an accident worth allowing: the second
	// generation produces a DIFFERENT key, so an incautious rerun would
	// orphan the key the genesis already lists.
	ErrExists = errors.New("keystore: refusing to overwrite an existing key file")
	// ErrBadKeyFile reports an unreadable, unparseable or self-inconsistent
	// key file.
	ErrBadKeyFile = errors.New("keystore: invalid key file")
	// ErrBadPermissions reports a key file readable by group or others. A
	// private key that leaks its permissions leaks its votes.
	ErrBadPermissions = errors.New("keystore: key file must be readable only by its owner (chmod 600)")
	// ErrWrongScheme reports that a caller needing an Ed25519 validator key was
	// handed a key file of another scheme.
	ErrWrongScheme = errors.New("keystore: key file is not an Ed25519 validator key")
)

// File is the JSON document written by Generate and read by Load.
type File struct {
	// Version pins the format. Load refuses anything it does not know.
	Version int `json:"version"`
	// Scheme is "ed25519", "shrincs", or absent (old files: ed25519).
	Scheme string `json:"scheme,omitempty"`
	// PrivateKey is hex key material: the 64-byte Ed25519 private key (128
	// characters) or the 82-byte SHRINCS secret key (164 characters).
	PrivateKey string `json:"private_key"`
	// PublicKey is the matching public key as hex: 32-byte Ed25519 or 48-byte
	// SHRINCS.
	// It is the convenience that lets an operator verify what a file signs
	// as WITHOUT loading the private half into any other tool.
	PublicKey string `json:"public_key"`
	// CreatedAt is the generation time, purely documentary.
	CreatedAt time.Time `json:"created_at"`
	// Note is optional operator annotation, ignored on load.
	Note string `json:"note,omitempty"`
}

// Key is a loaded account key of either scheme. PrivateKey is the 64-byte
// Ed25519 private key or the 82-byte SHRINCS secret key; PublicKey is 32 or 48
// bytes. Consumers derive an account with types.AddressFromPub(PublicKey).
type Key struct {
	Scheme     string
	PrivateKey []byte
	PublicKey  []byte
}

// SignTxHash signs a transaction signing hash with this account's scheme. For
// SHRINCS it produces a deterministic stateless signature under the
// transaction domain-separation context, and never touches the stateful mode:
// a chain cannot see a client's signature counter, so an account must not use
// a mode whose safety depends on it.
func (k *Key) SignTxHash(hash []byte) ([]byte, error) {
	switch k.Scheme {
	case SchemeSHRINCS:
		sig, err := shrincs.SignStateless(hash, []byte(types.PQTxContext), k.PrivateKey, nil)
		if err != nil {
			return nil, fmt.Errorf("keystore: stateless SHRINCS signing: %w", err)
		}
		return sig, nil
	case SchemeEd25519:
		if len(k.PrivateKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%w: Ed25519 private key is %d bytes, want %d", ErrBadKeyFile, len(k.PrivateKey), ed25519.PrivateKeySize)
		}
		return ed25519.Sign(ed25519.PrivateKey(k.PrivateKey), hash), nil
	default:
		return nil, fmt.Errorf("%w: cannot sign with scheme %q", ErrBadKeyFile, k.Scheme)
	}
}

// Generate creates a fresh Ed25519 keypair and writes it to path as a JSON
// key file with owner-only permissions. It refuses to overwrite an existing
// file (ErrExists): a keygen rerun that silently replaced the key would turn
// a running validator into an impostor of its own seat.
func Generate(path string) (*File, ed25519.PrivateKey, error) {
	pub, priv, err := crypto.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("keystore: generating key: %w", err)
	}
	f := &File{
		Version:    FileVersion,
		Scheme:     SchemeEd25519,
		PrivateKey: hex.EncodeToString(priv),
		PublicKey:  hex.EncodeToString(pub),
		CreatedAt:  time.Now().UTC(),
	}
	if err := writeNew(path, f); err != nil {
		return nil, nil, err
	}
	return f, priv, nil
}

// GeneratePQ creates a fresh post-quantum account key: a SHRINCS secret key
// derived from 48 random bytes. It writes the same owner-only, no-overwrite
// file as Generate, with scheme "shrincs".
func GeneratePQ(path string) (*File, *Key, error) {
	seed := make([]byte, shrincs.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, fmt.Errorf("keystore: generating SHRINCS seed: %w", err)
	}
	sk, pub, err := shrincs.Keygen(seed, pqShape, pqDepth)
	if err != nil {
		return nil, nil, fmt.Errorf("keystore: generating SHRINCS key: %w", err)
	}
	f := &File{
		Version:    FileVersion,
		Scheme:     SchemeSHRINCS,
		PrivateKey: hex.EncodeToString(sk),
		PublicKey:  hex.EncodeToString(pub),
		CreatedAt:  time.Now().UTC(),
	}
	if err := writeNew(path, f); err != nil {
		return nil, nil, err
	}
	return f, &Key{Scheme: SchemeSHRINCS, PrivateKey: sk, PublicKey: pub}, nil
}

// writeNew writes f to a new owner-only file at path and refuses to overwrite.
// The parent directory is made owner-only as well: a 0755 directory between a
// 0600 key and the world is how keys leak to co-hosted users.
func writeNew(path string, f *File) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("keystore: creating %s: %w", dir, err)
		}
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	// O_EXCL is the no-overwrite guarantee at open time, not a checked
	// beforehand race window. 0o600 is the mode the directory contract
	// expects; the explicit Chmod below pins it even under a shared umask.
	fd, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s (a second run always derives a DIFFERENT key; regenerate only on purpose, elsewhere)", ErrExists, path)
		}
		return fmt.Errorf("keystore: cannot create %s: %w", path, err)
	}
	if _, err := fd.Write(raw); err != nil {
		fd.Close()
		return fmt.Errorf("keystore: writing %s: %w", path, err)
	}
	if err := fd.Close(); err != nil {
		return fmt.Errorf("keystore: closing %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("keystore: pinning permissions on %s: %w", path, err)
	}
	return nil
}

// Load reads and validates the key file at path and returns its private key.
//
// Two things are checked beyond parseability, because a node that silently
// used a broken key file would sign as nobody:
//   - the recorded public key must equal the public key the private key
//     derives (a mangled copy fails here, at the operator, not on the wire);
//   - on Unix, the file must be owner-only readable (see ErrBadPermissions).
//     Windows has no Unix permission model; the check is skipped there and
//     file security rests on the filesystem's own ACLs.
func Load(path string) (ed25519.PrivateKey, error) {
	k, err := LoadAny(path)
	if err != nil {
		return nil, err
	}
	if k.Scheme != SchemeEd25519 {
		return nil, fmt.Errorf("%w: %s is a %s account key", ErrWrongScheme, path, k.Scheme)
	}
	return ed25519.PrivateKey(k.PrivateKey), nil
}

// LoadAny reads and validates either key scheme. Both halves of the file must
// agree: for Ed25519 the recorded public key is compared with the derived one;
// for SHRINCS the recorded public key, the 82-byte secret key and every derived
// root are recomputed from the 48-byte seed. The latter refuses an imported
// key whose roots were supplied rather than derived (the note's chapter 13
// pitfall: an HSM or host that only knows half the key).
func LoadAny(path string) (*Key, error) {
	if info, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("%w: cannot stat %s: %v", ErrBadKeyFile, path, err)
	} else if info.IsDir() {
		return nil, fmt.Errorf("%w: %s is a directory", ErrBadKeyFile, path)
	} else if perm := info.Mode().Perm(); perm&(0o077) != 0 && !isWindows {
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrBadPermissions, path, perm)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read %s: %v", ErrBadKeyFile, path, err)
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %s is not a key file: %v", ErrBadKeyFile, path, err)
	}
	if f.Version != FileVersion {
		return nil, fmt.Errorf("%w: %s declares format version %d, this build reads %d", ErrBadKeyFile, path, f.Version, FileVersion)
	}

	privBytes, err := hex.DecodeString(strings.TrimSpace(f.PrivateKey))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: private key is not hex: %v", ErrBadKeyFile, path, err)
	}
	switch f.Scheme {
	case "", SchemeEd25519:
		return loadEd25519(path, &f, privBytes)
	case SchemeSHRINCS:
		return loadSHRINCS(path, &f, privBytes)
	default:
		return nil, fmt.Errorf("%w: %s declares unknown scheme %q", ErrBadKeyFile, path, f.Scheme)
	}
}

func loadEd25519(path string, f *File, privBytes []byte) (*Key, error) {
	if len(privBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: %s: private key is %d bytes, want %d", ErrBadKeyFile, path, len(privBytes), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(privBytes)
	if len(f.PublicKey) > 0 {
		pubBytes, err := hex.DecodeString(strings.TrimSpace(f.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("%w: %s: public key is not hex: %v", ErrBadKeyFile, path, err)
		}
		derived, _ := priv.Public().(ed25519.PublicKey)
		if len(pubBytes) != ed25519.PublicKeySize || string(pubBytes) != string(derived) {
			return nil, fmt.Errorf("%w: %s: recorded public key does not match the private key (a damaged or doctored file)", ErrBadKeyFile, path)
		}
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	return &Key{Scheme: SchemeEd25519, PrivateKey: privBytes, PublicKey: pub}, nil
}

func loadSHRINCS(path string, f *File, sk []byte) (*Key, error) {
	if len(sk) != shrincs.SecretKeySize {
		return nil, fmt.Errorf("%w: %s: SHRINCS secret key is %d bytes, want %d", ErrBadKeyFile, path, len(sk), shrincs.SecretKeySize)
	}
	if sk[64] != pqShape || sk[65] != pqDepth {
		return nil, fmt.Errorf("%w: %s: SHRINCS account key must use the balanced depth-1 tree, got shape %d depth %d", ErrBadKeyFile, path, sk[64], sk[65])
	}
	// Re-derive from the seed rather than trust the stored roots. Keygen over
	// this smallest tree costs the top-layer XMSS tree once and two WOTS keys.
	derived, pub, err := shrincs.Keygen(sk[:shrincs.SeedSize], sk[64], sk[65])
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrBadKeyFile, path, err)
	}
	if !bytes.Equal(derived, sk) {
		return nil, fmt.Errorf("%w: %s: SHRINCS secret key does not derive from its seed (a supplied or damaged root)", ErrBadKeyFile, path)
	}
	if len(f.PublicKey) > 0 {
		pubBytes, err := hex.DecodeString(strings.TrimSpace(f.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("%w: %s: public key is not hex: %v", ErrBadKeyFile, path, err)
		}
		if !bytes.Equal(pubBytes, pub) {
			return nil, fmt.Errorf("%w: %s: recorded public key does not match the SHRINCS secret key (a damaged or doctored file)", ErrBadKeyFile, path)
		}
	}
	return &Key{Scheme: SchemeSHRINCS, PrivateKey: sk, PublicKey: pub}, nil
}

// isWindows keeps the Unix-only permission check from refusing every key file
// on Windows, where os.Stat reports no Unix mode bits.
var isWindows = os.PathSeparator == '\\'
