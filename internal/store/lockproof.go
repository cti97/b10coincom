package store

// The lock PROOF: the block bytes and the polka a lock rests on.
//
// WHY THIS FILE EXISTS (audit-2026-11-30, F-3). locks.log records a promise as
// (height, round, blockID) and nothing else - deliberately, because that is
// the whole promise and it must stay small and append-only. But a seat that
// restarts holding a lock it alone held at a stalled height comes back with an
// ID it cannot re-propose: it prevotes nil on every other block, and with a
// quorum equal to the whole committee no other polka can ever form without it.
// The height then never commits, and only a hand-edited locks.log clears it.
//
// The audit reproduced that wedge at engine level (300-900 rounds with churn),
// and found the live chain had already restarted into it 55 times without
// striking a sole lock by luck. This record is the fix: the evidence needed to
// RE-PROPOSE the locked block, written beside the lock, before the precommit
// that takes the lock is signed.
//
// WHY ONE RECORD, NOT A LOG. A validator needs the proof for exactly one
// height: the one it is judging. Once that height commits, a lock at it can
// never be voted on again; a future height cannot be locked yet. So the file
// holds the LATEST proof and is rewritten atomically (temp + rename), which is
// also why it cannot be pruned into an unbounded log: its size is one record.
//
// WHAT A MISSING OR CORRUPT FILE COSTS. Nothing unsafe: the lock itself still
// stands in locks.log, and the node behaves exactly as it did before this file
// existed (locked, cannot re-propose). That degradation is the point - this
// file buys liveness, and must never be able to weaken a promise.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
)

// lockProofName holds the single latest lock proof. Like locks.log, the name
// deliberately does not end in ".seg": nothing treats it as a block segment.
const lockProofName = "lockproof.log"

// LockProofRecord is the evidence a lock rests on, in the form a restarted
// engine needs to re-propose it: the block's encoded bytes, the prevotes that
// formed the polka (in encodeJustification's wire shape, which the consensus
// package owns), and the round those votes were cast in - the ValidRound a
// re-proposal must claim.
type LockProofRecord struct {
	Height        uint64
	Round         uint32
	BlockID       [32]byte
	ValidRound    int64
	Block         []byte
	Justification []byte
}

// lockProofFixedLen is the fixed part of the payload: height, round, block ID,
// valid round, and the two length prefixes. The rest is the two blobs.
const lockProofFixedLen = 8 + 4 + 32 + 8 + 4 + 4

// maxLockProofBlob bounds each blob so a corrupt length cannot make the reader
// allocate without limit. A block is a few hundred bytes and a three-seat
// justification well under 1 KiB; 8 MiB is far above any legitimate record and
// far below what a forged length would ask for.
const maxLockProofBlob = 8 << 20

func encodeLockProof(rec LockProofRecord) []byte {
	out := make([]byte, lockProofFixedLen+len(rec.Block)+len(rec.Justification))
	binary.BigEndian.PutUint64(out[0:8], rec.Height)
	binary.BigEndian.PutUint32(out[8:12], rec.Round)
	copy(out[12:44], rec.BlockID[:])
	binary.BigEndian.PutUint64(out[44:52], uint64(rec.ValidRound))
	binary.BigEndian.PutUint32(out[52:56], uint32(len(rec.Block)))
	binary.BigEndian.PutUint32(out[56:60], uint32(len(rec.Justification)))
	copy(out[60:], rec.Block)
	copy(out[60+len(rec.Block):], rec.Justification)
	return out
}

func decodeLockProof(payload []byte) (LockProofRecord, error) {
	var rec LockProofRecord
	if len(payload) < lockProofFixedLen {
		return rec, fmt.Errorf("lock proof payload is %d bytes, want at least %d", len(payload), lockProofFixedLen)
	}
	blockLen := binary.BigEndian.Uint32(payload[52:56])
	justLen := binary.BigEndian.Uint32(payload[56:60])
	if blockLen > maxLockProofBlob || justLen > maxLockProofBlob {
		return rec, errors.New("lock proof names a blob larger than any legitimate record")
	}
	if int64(len(payload)) != int64(lockProofFixedLen)+int64(blockLen)+int64(justLen) {
		return rec, errors.New("lock proof lengths do not add up to its payload")
	}
	rec.Height = binary.BigEndian.Uint64(payload[0:8])
	rec.Round = binary.BigEndian.Uint32(payload[8:12])
	copy(rec.BlockID[:], payload[12:44])
	rec.ValidRound = int64(binary.BigEndian.Uint64(payload[44:52]))
	rec.Block = append([]byte(nil), payload[60:60+blockLen]...)
	rec.Justification = append([]byte(nil), payload[60+blockLen:]...)
	return rec, nil
}

// PutLockProof writes the proof of the lock this node currently holds,
// replacing any earlier one, and returns only once it is on disk.
//
// Atomic by construction: the record is written and fsynced to a temporary
// file, then renamed over the real name, then the directory is fsynced. A
// crash at any point leaves either the previous proof or the new one - never a
// half-written record that a restart would have to interpret.
func (s *Store) PutLockProof(rec LockProofRecord) error {
	payload := encodeLockProof(rec)
	tmp := filepath.Join(s.dir, lockProofName+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if err := writeRecord(f, payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, lockProofName)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(s.dir)
	return nil
}

// LockProof returns the latest proof, or false when there is none - the state
// of every store written before this file existed, and of a store whose proof
// was never needed. A corrupt file is reported as absent rather than as an
// error: the caller's fallback (locked, cannot re-propose) is safe, and a node
// must not refuse to start because a liveness hint is unreadable.
func (s *Store) LockProof() (LockProofRecord, bool) {
	var rec LockProofRecord
	data, err := os.ReadFile(filepath.Join(s.dir, lockProofName))
	if err != nil {
		return rec, false
	}
	// One record framed exactly as writeRecord frames it: 8-byte length,
	// 4-byte header CRC, payload, 4-byte trailer CRC.
	const headerLen, trailerLen = 8 + 4, 4
	if len(data) < headerLen+trailerLen {
		return rec, false
	}
	n := binary.BigEndian.Uint64(data[0:8])
	// EXACTLY one record fills the file. A short read is torn and a long one
	// has bytes this writer never put there; both are "no proof", never "read
	// what fits" - the engine's fallback is safe, a half-guessed block is not.
	if n == 0 || uint64(len(data)) != uint64(headerLen)+n+uint64(trailerLen) {
		return rec, false
	}
	payload := data[headerLen : headerLen+int(n)]
	// The header CRC covers the length field plus the CRC field itself; the
	// trailer covers everything before it. Checking both makes a bit flip in
	// either the length or the payload a miss, not a bogus block.
	if binary.BigEndian.Uint32(data[8:12]) != crc32.Checksum(data[0:8], crcTable) {
		return rec, false
	}
	if binary.BigEndian.Uint32(data[headerLen+int(n):]) != crc32.Checksum(data[:headerLen+int(n)], crcTable) {
		return rec, false
	}
	rec, err = decodeLockProof(payload)
	if err != nil {
		return LockProofRecord{}, false
	}
	return rec, true
}
