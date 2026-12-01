package store

// The lock proof's whole job is to survive a crash and be readable at exactly
// the moment the node has a lock and no memory of why. Its tests are therefore
// about the two ways that can fail: the record must round-trip byte-for-byte,
// and anything that is not a complete record must read as ABSENT - never as a
// block the engine would then re-propose under a promise it never made.

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// openTempStore is a store on a fresh directory, opened through the real Open
// so the layout it reads is the layout a node writes.
func openTempStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func sampleProof() LockProofRecord {
	var id [32]byte
	copy(id[:], "locked-block-id")
	return LockProofRecord{
		Height:        4200,
		Round:         15,
		BlockID:       id,
		ValidRound:    12,
		Block:         []byte("a block, encoded"),
		Justification: []byte("three prevotes, encoded"),
	}
}

func TestLockProofRoundTrips(t *testing.T) {
	s := openTempStore(t)
	want := sampleProof()
	if err := s.PutLockProof(want); err != nil {
		t.Fatalf("PutLockProof: %v", err)
	}
	got, ok := s.LockProof()
	if !ok {
		t.Fatal("LockProof found nothing after a successful write")
	}
	if got.Height != want.Height || got.Round != want.Round || got.BlockID != want.BlockID || got.ValidRound != want.ValidRound {
		t.Fatalf("header round-trip = %+v, want %+v", got, want)
	}
	if !bytes.Equal(got.Block, want.Block) || !bytes.Equal(got.Justification, want.Justification) {
		t.Fatal("the blobs did not round-trip byte for byte")
	}
}

// A second write REPLACES the first: the file is the latest proof, not a log,
// because a validator needs the proof for exactly one height.
func TestLockProofKeepsOnlyTheLatest(t *testing.T) {
	s := openTempStore(t)
	first := sampleProof()
	if err := s.PutLockProof(first); err != nil {
		t.Fatal(err)
	}
	second := sampleProof()
	second.Height = 4201
	second.Block = []byte("a different block")
	if err := s.PutLockProof(second); err != nil {
		t.Fatal(err)
	}
	got, ok := s.LockProof()
	if !ok {
		t.Fatal("LockProof found nothing after the second write")
	}
	if got.Height != 4201 || !bytes.Equal(got.Block, second.Block) {
		t.Fatalf("LockProof = height %d block %q, want the second write", got.Height, got.Block)
	}
	// And the temporary file must not be left behind for a later Open to trip
	// over.
	if _, err := os.Stat(filepath.Join(s.dir, lockProofName+".tmp")); !os.IsNotExist(err) {
		t.Fatalf("PutLockProof left its temporary file behind: %v", err)
	}
}

func TestLockProofAbsentIsNotAnError(t *testing.T) {
	s := openTempStore(t)
	if _, ok := s.LockProof(); ok {
		t.Fatal("a store that never wrote a proof reported one")
	}
}

// Every corruption shape must read as absent. The engine's fallback (locked,
// cannot re-propose) is safe; a half-parsed record is not.
func TestLockProofCorruptionReadsAsAbsent(t *testing.T) {
	base := openTempStore(t)
	if err := base.PutLockProof(sampleProof()); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(filepath.Join(base.dir, lockProofName))
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string][]byte{
		"empty":            {},
		"header only":      good[:8],
		"truncated frame":  good[:len(good)-6],
		"flipped length":   flip(good, 7),
		"flipped payload":  flip(good, 20),
		"flipped trailer":  flip(good, len(good)-1),
		"trailing garbage": append(append([]byte(nil), good...), 0xff),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			s := openTempStore(t)
			if err := os.WriteFile(filepath.Join(s.dir, lockProofName), data, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, ok := s.LockProof(); ok {
				t.Fatalf("a %s lock proof was accepted", name)
			}
		})
	}
}

func flip(b []byte, at int) []byte {
	out := append([]byte(nil), b...)
	if at < len(out) {
		out[at] ^= 0xff
	}
	return out
}
