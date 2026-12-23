// Package shrincs implements SHRINCS 0.2.0, the stateless hash-based
// signature scheme with a stateful fast path described in
// https://github.com/anthropics/crypto-notes (note 000011, chapter 11), and
// the SHRINCS BIP. It is a port of the note's reference Python implementation
// (scripts/shrincs/shrincs.py) and is checked against the note's 166 published
// verifier vectors, valid and invalid.
//
// SHRINCS is built from SHA-256 alone. Its one-time keys are WOTS chains
// (w = 16) and its many-time layers are FORS few-time keys and XMSS hypertrees,
// the same ingredients as SLH-DSA (FIPS 205) with SHA-256, n = 16. The
// stateless mode is SLH-DSA with the parameters below, keyed by the stateless
// root; a signature is 5,777 bytes and needs no state. The stateful mode is a
// separate FXMSS tree keyed by the stateful root; a signature is a few hundred
// bytes, but the signer must never reuse a state, because a handful of
// signatures under one leaf reveals enough WOTS links to forge.
//
// A public key is 48 bytes (pk_seed | sl_root | sf_root) and a secret key is 82
// bytes (seed | sl_root | structure | sf_root). A signature's first byte is its
// tree height: 255 means stateless, any smaller value selects the stateful
// leaf at that height. A b10coin account must call VerifyStateless, never
// Verify: a chain cannot enforce a client's state counter, and a stateful leaf
// that is signed from twice is a broken key, not a valid second transaction.
//
// This code is written to be read and is not constant-time. It does not handle
// secret zeroization; callers holding keys should clear their own buffers.
package shrincs

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// PublicKeySize is pk_seed (16) | sl_root (16) | sf_root (16).
	PublicKeySize = 48
	// SecretKeySize is seed (48) | sl_root (16) | structure (2) | sf_root (16).
	SecretKeySize = 82
	// SeedSize is the secret seed shrincs_keygen takes: sk_seed | sk_prf | pk_seed,
	// three 16-byte words. The seed's middle word (sk_prf) is not used by the
	// reference implementation's key generation, but is part of the format.
	SeedSize = 48
	// StatelessSignatureSize is the size of a stateless signature including the
	// leading height byte: 1 + 16 (R) + 2,240 (FORS) + 5 * 704 (hypertree).
	StatelessSignatureSize = 5777

	// StatelessHeight is the first byte of a stateless signature.
	StatelessHeight = 255

	// ShapeUnbalanced and ShapeBalanced name the two stateful tree shapes.
	ShapeUnbalanced byte = 0
	ShapeBalanced   byte = 1

	wordSize = 16

	// Stateless parameters: layer count, XMSS height, FORS height and count.
	sphxLayerCount = 5
	sphxXMSSHeight = 9
	sphxFORSHeight = 13
	sphxFORSCount  = 10

	// WOTS chain parameters. A stateless WOTS key signs 32 message digits and a
	// 3-digit checksum; a stateful one signs 32 digits with a fixed sum.
	wotsChainBits    = 4
	wotsChainEnd     = 15
	wotsTWCount1     = 32
	wotsTWCount2     = 3
	wotsTWCount      = wotsTWCount1 + wotsTWCount2
	wotsCCount       = 32
	wotsCConstantSum = 240

	// The stateful root sits at the greatest height, 255. That height as a
	// signature's first byte therefore means "stateless".
	fxmssHeight          = 255
	fxmssIndexBits       = 64
	fxmssShapeUnbalanced = 0
	fxmssShapeBalanced   = 1

	// Address types, from the SHRINCS specification.
	slWotsTwHash byte = 0
	slWotsTwPK   byte = 1
	slXMSSTree   byte = 2
	slFORSTree   byte = 3
	slFORSRoots  byte = 4
	slWotsTwPRF  byte = 5
	slFORSPRF    byte = 6

	sfWotsCHash  byte = 16
	sfWotsCPK    byte = 17
	sfFXMSSTree  byte = 18
	sfWotsCPRF   byte = 21
	sfWotsCGrind byte = 22

	wotsTWChainsSize  = wordSize * wotsTWCount
	wotsCChainsSize   = wordSize * wotsCCount
	forsSignatureSize = wordSize * sphxFORSCount * (1 + sphxFORSHeight)
	sphxXMSSSigsSize  = wotsTWChainsSize + wordSize*sphxXMSSHeight
	sphxSignatureSize = wordSize + forsSignatureSize + sphxLayerCount*sphxXMSSSigsSize
	sphxTreeIndexBits = sphxXMSSHeight * (sphxLayerCount - 1)
	forsDigestSize    = (sphxFORSCount*sphxFORSHeight + 7) / 8
	digestTreeIdxSize = (sphxTreeIndexBits + 7) / 8
	digestLeafIdxSize = (sphxXMSSHeight + 7) / 8
)

// Errors returned by the generating and signing half of the package.
var (
	ErrBadSeed      = errors.New("shrincs: bad seed or tree structure")
	ErrBadKey       = errors.New("shrincs: bad secret key")
	ErrBadSignature = errors.New("shrincs: bad signature")
	ErrNoState      = errors.New("shrincs: the stateful tree has no leaf for this state")
)

func ceilBytes(bits int) int { return (bits + 7) / 8 }

// toBytes renders x as a big-endian integer of size bytes. x must fit.
func toBytes(x uint64, size int) []byte {
	out := make([]byte, size)
	for i := size - 1; i >= 0; i-- {
		out[i] = byte(x)
		x >>= 8
	}
	return out
}

// fromBytes reads a big-endian unsigned integer. Fields are at most 8 bytes
// (the stateful leaf index is capped at the 64-bit index width), so a uint64
// is exact.
func fromBytes(b []byte) uint64 {
	var x uint64
	for _, c := range b {
		x = x<<8 | uint64(c)
	}
	return x
}

// base2b returns the first count big-endian base-2^b digits of data. Every
// caller asks for no more bits than the field holds, so shifts stay >= 0.
func base2b(data []byte, b, count int) []int {
	out := make([]int, count)
	for i := 0; i < count; i++ {
		// A digit is (x >> (bits - b*(i+1))) mod 2^b, i.e. x's bits at
		// positions [bits-b*(i+1), bits-b*i-1]. Counting from the most
		// significant bit of data, those are offsets [b*i, b*i+b-1]. The
		// largest field is 17 bytes (136 bits), which does not fit a
		// uint64, so read the bits directly from the bytes.
		out[i] = readBits(data, b*i, b)
	}
	return out
}

// readBits reads b bits starting at bit offset shift from the start of data,
// both counted from the most significant bit of data[0].
func readBits(data []byte, shift, b int) int {
	v := 0
	for i := 0; i < b; i++ {
		bit := shift + i
		byteIdx := bit / 8
		if byteIdx >= len(data) {
			v <<= 1
			continue
		}
		bitInByte := 7 - uint(bit%8)
		v = v<<1 | int((data[byteIdx]>>bitInByte)&1)
	}
	return v
}

// word returns the i-th 16-byte word of data.
func word(data []byte, i int) []byte { return data[wordSize*i : wordSize*(i+1)] }

// words splits data into consecutive 16-byte words. The result aliases data.
func words(data []byte) [][]byte {
	out := make([][]byte, 0, len(data)/wordSize)
	for i := 0; i < len(data); i += wordSize {
		out = append(out, data[i:i+wordSize])
	}
	return out
}

// encodeMessage is FIPS 205's encoding of a context and a not-prehashed
// message: the context length as two bytes, the context, the message.
func encodeMessage(ctx, message []byte) []byte {
	out := make([]byte, 2+len(ctx)+len(message))
	binary.BigEndian.PutUint16(out[:2], uint16(len(ctx)))
	copy(out[2:], ctx)
	copy(out[2+len(ctx):], message)
	return out
}

// address is the 22-byte SHRINCS hash address: a layer or height (1), a tree or
// node index (8), a type (1) and three 32-bit words.
type address [22]byte

func makeAddress(level byte, index uint64, kind byte, a, b, c uint32) address {
	var ad address
	ad[0] = level
	binary.BigEndian.PutUint64(ad[1:9], index)
	ad[9] = kind
	binary.BigEndian.PutUint32(ad[10:14], a)
	binary.BigEndian.PutUint32(ad[14:18], b)
	binary.BigEndian.PutUint32(ad[18:22], c)
	return ad
}

func wotsTwPRF(layer byte, tree, keypair uint64, chain int) address {
	return makeAddress(layer, tree, slWotsTwPRF, uint32(keypair), uint32(chain), 0)
}

func wotsTwHash(layer byte, tree, keypair uint64, chain, link int) address {
	return makeAddress(layer, tree, slWotsTwHash, uint32(keypair), uint32(chain), uint32(link))
}

func wotsTwPK(layer byte, tree, keypair uint64) address {
	return makeAddress(layer, tree, slWotsTwPK, uint32(keypair), 0, 0)
}

func xmssTree(layer byte, tree uint64, height int, index uint64) address {
	return makeAddress(layer, tree, slXMSSTree, 0, uint32(height), uint32(index))
}

func forsPRF(layer byte, tree, keypair uint64, index uint64) address {
	return makeAddress(layer, tree, slFORSPRF, uint32(keypair), 0, uint32(index))
}

func forsTree(layer byte, tree, keypair uint64, height int, index uint64) address {
	return makeAddress(layer, tree, slFORSTree, uint32(keypair), uint32(height), uint32(index))
}

func forsRoots(layer byte, tree, keypair uint64) address {
	return makeAddress(layer, tree, slFORSRoots, uint32(keypair), 0, 0)
}

// wotsCPrf gives each tree structure its own secrets.
func wotsCPrf(height byte, index uint64, shape, depth byte, chain int) address {
	return makeAddress(height, index, sfWotsCPRF, uint32(shape)<<24|uint32(depth)<<16, uint32(chain), 0)
}

func wotsCHash(height byte, index uint64, chain, link int) address {
	return makeAddress(height, index, sfWotsCHash, 0, uint32(chain), uint32(link))
}

func wotsCPk(height byte, index uint64) address {
	return makeAddress(height, index, sfWotsCPK, 0, 0, 0)
}

func wotsCGrind(height byte, index uint64) address {
	return makeAddress(height, index, sfWotsCGrind, 0, 0, 0)
}

func fxmssTree(height byte, index uint64) address {
	return makeAddress(height, index, sfFXMSSTree, 0, 0, 0)
}

// position is the first nine bytes of a stateful leaf's address.
func position(height byte, index uint64) []byte {
	out := make([]byte, 9)
	out[0] = height
	binary.BigEndian.PutUint64(out[1:], index)
	return out
}

// tweakedHash is SHRINCS's one hash under six names: SHA-256 of
// pk_seed | 48 zero bytes | address | data, truncated to 16 bytes. All six
// wrappers (F, H, T_sl, T_sf, T_k, PRF) have the same shape, so they share this.
func tweakedHash(pkSeed []byte, ad address, data []byte) []byte {
	return tweakedHashParts(pkSeed, ad[:], data)
}

func tweakedHashParts(pkSeed, ad, data []byte) []byte {
	// data is a WOTS chain (560 bytes), a Merkle pair (32), or a single word
	// (16); the address is at most 22 bytes and HGrind is the one caller that
	// uses a shorter address, through its own buffer below.
	buf := make([]byte, wordSize+48+len(ad)+len(data))
	copy(buf[:wordSize], pkSeed)
	copy(buf[wordSize+48:wordSize+48+len(ad)], ad)
	copy(buf[wordSize+48+len(ad):], data)
	sum := sha256.Sum256(buf)
	out := make([]byte, wordSize)
	copy(out, sum[:wordSize])
	return out
}

func F(pkSeed []byte, ad address, link []byte) []byte { return tweakedHash(pkSeed, ad, link) }
func H(pkSeed []byte, ad address, children []byte) []byte {
	return tweakedHash(pkSeed, ad, children)
}
func TSl(pkSeed []byte, ad address, ends []byte) []byte { return tweakedHash(pkSeed, ad, ends) }
func TSf(pkSeed []byte, ad address, ends []byte) []byte { return tweakedHash(pkSeed, ad, ends) }
func TK(pkSeed []byte, ad address, roots []byte) []byte { return tweakedHash(pkSeed, ad, roots) }
func PRF(pkSeed, skSeed []byte, ad address) []byte {
	return tweakedHash(pkSeed, ad, skSeed)
}

// HGrind is the stateful counter-grinding hash: the address is truncated to
// its first 10 bytes, then the 32-byte digest, eight zero bytes and a 2-byte
// counter are appended before the common prefix and hashing.
func HGrind(pkSeed []byte, ad address, digest []byte, counter uint16) []byte {
	var buf [wordSize + 48 + 10 + 32 + 8 + 2]byte
	copy(buf[:wordSize], pkSeed)
	copy(buf[wordSize+48:wordSize+48+10], ad[:10])
	copy(buf[wordSize+48+10:], digest)
	binary.BigEndian.PutUint16(buf[len(buf)-2:], counter)
	sum := sha256.Sum256(buf[:])
	out := make([]byte, wordSize)
	copy(out, sum[:wordSize])
	return out
}

// HMsgSl is the first block of FIPS 205's MGF1 output, the only block these
// parameters use.
func HMsgSl(R, pkSeed, slRoot, message []byte) []byte {
	inner := sha256.New()
	inner.Write(R)
	inner.Write(pkSeed)
	inner.Write(slRoot)
	inner.Write(message)
	h := sha256.New()
	h.Write(R)
	h.Write(pkSeed)
	h.Write(inner.Sum(nil))
	h.Write([]byte{0, 0, 0, 0})
	return h.Sum(nil)
}

func HMsgSf(R, pkSeed, sfRoot []byte, height byte, index uint64, message []byte) []byte {
	at := position(height, index)
	inner := sha256.New()
	inner.Write(R)
	inner.Write(pkSeed)
	inner.Write(sfRoot)
	inner.Write(at)
	inner.Write(message)
	h := sha256.New()
	h.Write(R)
	h.Write(pkSeed)
	h.Write(inner.Sum(nil))
	h.Write(at)
	return h.Sum(nil)
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func PRFMsgSl(skPrf, optRand, message []byte) []byte {
	data := make([]byte, 0, len(optRand)+len(message))
	data = append(data, optRand...)
	data = append(data, message...)
	return hmacSHA256(skPrf, data)[:wordSize]
}

func PRFMsgSf(skPrf, pkSeed []byte, height byte, index uint64, message []byte) []byte {
	key := make([]byte, 64)
	copy(key, skPrf)
	for i := len(skPrf); i < 64; i++ {
		key[i] = 0xff
	}
	data := make([]byte, 0, len(pkSeed)+9+len(message))
	data = append(data, pkSeed...)
	data = append(data, position(height, index)...)
	data = append(data, message...)
	return hmacSHA256(key, data)[:wordSize]
}

// merkleRoot climbs from node at index through path, one 16-byte sibling per
// level. nodeAddress addresses each parent by levels climbed and parent index.
func merkleRoot(pkSeed, node []byte, index uint64, path []byte, nodeAddress func(levels int, index uint64) address) []byte {
	for level := 0; level < len(path)/wordSize; level++ {
		sibling := word(path, level)
		children := make([]byte, 2*wordSize)
		if (index>>uint(level))&1 == 1 {
			copy(children, sibling)
			copy(children[wordSize:], node)
		} else {
			copy(children, node)
			copy(children[wordSize:], sibling)
		}
		node = H(pkSeed, nodeAddress(level+1, index>>uint(level+1)), children)
	}
	return node
}

// ---------------------------------------------------------------------------
// The stateless mode: one-time keys with a checksum, then the hypertree
// ---------------------------------------------------------------------------

func wotsTwMessageToIndexes(message []byte) [wotsTWCount]int {
	var out [wotsTWCount]int
	digits := base2b(message, wotsChainBits, wotsTWCount1)
	sum := 0
	for i, d := range digits {
		out[i] = d
		sum += d
	}
	checksum := wotsChainEnd*wotsTWCount1 - sum
	extra := base2b(toBytes(uint64(checksum)<<4, 2), wotsChainBits, wotsTWCount2)
	for i, d := range extra {
		out[wotsTWCount1+i] = d
	}
	return out
}

func wotsTwChainIter(x []byte, start, stop int, pkSeed []byte, layer byte, tree, keypair uint64, chain int) []byte {
	for link := start; link < stop; link++ {
		x = F(pkSeed, wotsTwHash(layer, tree, keypair, chain, link), x)
	}
	return x
}

func wotsTwLinks(stops []int, skSeed, pkSeed []byte, layer byte, tree, keypair uint64) []byte {
	out := make([]byte, 0, wotsTWChainsSize)
	for i, stop := range stops {
		x := PRF(pkSeed, skSeed, wotsTwPRF(layer, tree, keypair, i))
		out = append(out, wotsTwChainIter(x, 0, stop, pkSeed, layer, tree, keypair, i)...)
	}
	return out
}

func wotsTwPubkeyGen(skSeed, pkSeed []byte, layer byte, tree, keypair uint64) []byte {
	stops := make([]int, wotsTWCount)
	for i := range stops {
		stops[i] = wotsChainEnd
	}
	ends := wotsTwLinks(stops, skSeed, pkSeed, layer, tree, keypair)
	return TSl(pkSeed, wotsTwPK(layer, tree, keypair), ends)
}

func wotsTwSign(message, skSeed, pkSeed []byte, layer byte, tree, keypair uint64) []byte {
	idx := wotsTwMessageToIndexes(message)
	return wotsTwLinks(idx[:], skSeed, pkSeed, layer, tree, keypair)
}

func wotsTwPubkeyFromSig(signature, message, pkSeed []byte, layer byte, tree, keypair uint64) []byte {
	idx := wotsTwMessageToIndexes(message)
	ends := make([]byte, 0, wotsTWChainsSize)
	for i, start := range idx {
		ends = append(ends, wotsTwChainIter(word(signature, i), start, wotsChainEnd, pkSeed, layer, tree, keypair, i)...)
	}
	return TSl(pkSeed, wotsTwPK(layer, tree, keypair), ends)
}

func xmssNode(skSeed []byte, index uint64, height int, pkSeed []byte, layer byte, tree uint64) []byte {
	if height == 0 {
		return wotsTwPubkeyGen(skSeed, pkSeed, layer, tree, index)
	}
	left := xmssNode(skSeed, 2*index, height-1, pkSeed, layer, tree)
	right := xmssNode(skSeed, 2*index+1, height-1, pkSeed, layer, tree)
	children := make([]byte, 0, 2*wordSize)
	children = append(children, left...)
	children = append(children, right...)
	return H(pkSeed, xmssTree(layer, tree, height, index), children)
}

func xmssSign(message, skSeed []byte, keypair uint64, pkSeed []byte, layer byte, tree uint64) []byte {
	out := wotsTwSign(message, skSeed, pkSeed, layer, tree, keypair)
	for z := 0; z < sphxXMSSHeight; z++ {
		out = append(out, xmssNode(skSeed, (keypair>>uint(z))^1, z, pkSeed, layer, tree)...)
	}
	return out
}

func xmssPubkeyFromSig(keypair uint64, signature, message, pkSeed []byte, layer byte, tree uint64) []byte {
	leaf := wotsTwPubkeyFromSig(signature, message, pkSeed, layer, tree, keypair)
	path := signature[wotsTWChainsSize:]
	return merkleRoot(pkSeed, leaf, keypair, path, func(z int, i uint64) address {
		return xmssTree(layer, tree, z, i)
	})
}

func hypertreeSign(message, skSeed, pkSeed []byte, tree, keypair uint64) []byte {
	out := make([]byte, 0, sphxLayerCount*sphxXMSSSigsSize)
	for layer := 0; layer < sphxLayerCount; layer++ {
		part := xmssSign(message, skSeed, keypair, pkSeed, byte(layer), tree)
		out = append(out, part...)
		if layer < sphxLayerCount-1 {
			message = xmssPubkeyFromSig(keypair, part, message, pkSeed, byte(layer), tree)
			// divmod(tree, 2^h'): the next tree is tree >> h', and the next
			// keypair is the low h' bits of this tree (the parent's leaf).
			tree, keypair = tree>>sphxXMSSHeight, tree&((1<<sphxXMSSHeight)-1)
		}
	}
	return out
}

func hypertreeRootFromSig(signature, message, pkSeed []byte, tree, keypair uint64) []byte {
	for layer := 0; layer < sphxLayerCount; layer++ {
		part := signature[layer*sphxXMSSSigsSize:][:sphxXMSSSigsSize]
		message = xmssPubkeyFromSig(keypair, part, message, pkSeed, byte(layer), tree)
		tree, keypair = tree>>sphxXMSSHeight, tree&((1<<sphxXMSSHeight)-1)
	}
	return message
}

// forsIndexes returns the ten FORS leaf indices: tree j contributes the digit
// at j * 2^a plus its 13-bit digit.
func forsIndexes(digest []byte) [sphxFORSCount]uint64 {
	digits := base2b(digest, sphxFORSHeight, sphxFORSCount)
	var out [sphxFORSCount]uint64
	for j, d := range digits {
		out[j] = uint64(j)<<sphxFORSHeight | uint64(d)
	}
	return out
}

func forsSKGen(skSeed, pkSeed []byte, layer byte, tree, keypair, index uint64) []byte {
	return PRF(pkSeed, skSeed, forsPRF(layer, tree, keypair, index))
}

func forsNode(skSeed []byte, index uint64, height int, pkSeed []byte, layer byte, tree, keypair uint64) []byte {
	if height == 0 {
		return F(pkSeed, forsTree(layer, tree, keypair, 0, index), forsSKGen(skSeed, pkSeed, layer, tree, keypair, index))
	}
	left := forsNode(skSeed, 2*index, height-1, pkSeed, layer, tree, keypair)
	right := forsNode(skSeed, 2*index+1, height-1, pkSeed, layer, tree, keypair)
	children := make([]byte, 0, 2*wordSize)
	children = append(children, left...)
	children = append(children, right...)
	return H(pkSeed, forsTree(layer, tree, keypair, height, index), children)
}

func forsSign(digest, skSeed, pkSeed []byte, layer byte, tree, keypair uint64) []byte {
	out := make([]byte, 0, forsSignatureSize)
	for _, index := range forsIndexes(digest) {
		out = append(out, forsSKGen(skSeed, pkSeed, layer, tree, keypair, index)...)
		for z := 0; z < sphxFORSHeight; z++ {
			out = append(out, forsNode(skSeed, (index>>uint(z))^1, z, pkSeed, layer, tree, keypair)...)
		}
	}
	return out
}

func forsPubkeyFromSig(signature, digest, pkSeed []byte, layer byte, tree, keypair uint64) []byte {
	size := wordSize * (1 + sphxFORSHeight)
	roots := make([]byte, 0, sphxFORSCount*wordSize)
	nodeAddress := func(z int, i uint64) address { return forsTree(layer, tree, keypair, z, i) }
	for j, index := range forsIndexes(digest) {
		part := signature[j*size:][:size]
		leaf := F(pkSeed, nodeAddress(0, index), part[:wordSize])
		roots = append(roots, merkleRoot(pkSeed, leaf, index, part[wordSize:], nodeAddress)...)
	}
	return TK(pkSeed, forsRoots(layer, tree, keypair), roots)
}

// slhDSADigestMessage returns what the few-time key signs and that key's tree
// and keypair in the bottom layer.
func slhDSADigestMessage(R, pkSeed, slRoot, message []byte) (digest []byte, tree, keypair uint64) {
	d := HMsgSl(R, pkSeed, slRoot, message)
	rest := d[forsDigestSize:]
	tree = fromBytes(rest[:digestTreeIdxSize])
	keypair = fromBytes(rest[digestTreeIdxSize:][:digestLeafIdxSize])
	const treeMask = uint64(1)<<sphxTreeIndexBits - 1
	return d[:forsDigestSize], tree & treeMask, keypair & (1<<sphxXMSSHeight - 1)
}

// slhDSASign is deterministic when optRand is nil.
func slhDSASign(message, ctx, skSeed, skPrf, pkSeed, slRoot, optRand []byte) []byte {
	encoded := encodeMessage(ctx, message)
	rand := pkSeed
	if optRand != nil {
		rand = optRand
	}
	R := PRFMsgSl(skPrf, rand, encoded)
	digest, tree, keypair := slhDSADigestMessage(R, pkSeed, slRoot, encoded)
	fors := forsSign(digest, skSeed, pkSeed, 0, tree, keypair)
	forsPK := forsPubkeyFromSig(fors, digest, pkSeed, 0, tree, keypair)
	out := make([]byte, 0, sphxSignatureSize)
	out = append(out, R...)
	out = append(out, fors...)
	out = append(out, hypertreeSign(forsPK, skSeed, pkSeed, tree, keypair)...)
	return out
}

func slhDSAVerify(message, signature, ctx, pkSeed, slRoot []byte) bool {
	if len(signature) != sphxSignatureSize {
		return false
	}
	R := signature[:wordSize]
	fors := signature[wordSize : wordSize+forsSignatureSize]
	hypertree := signature[wordSize+forsSignatureSize:]
	digest, tree, keypair := slhDSADigestMessage(R, pkSeed, slRoot, encodeMessage(ctx, message))
	forsPK := forsPubkeyFromSig(fors, digest, pkSeed, 0, tree, keypair)
	root := hypertreeRootFromSig(hypertree, forsPK, pkSeed, tree, keypair)
	return bytes.Equal(root, slRoot)
}

// ---------------------------------------------------------------------------
// The stateful mode: one-time keys with a fixed digit sum and an FXMSS tree
// ---------------------------------------------------------------------------

func wotsCMapDigest(pkSeed, digest []byte, height int, index uint64, counter uint16) ([]int, bool) {
	hashed := HGrind(pkSeed, wotsCGrind(byte(height), index), digest, counter)
	digits := base2b(hashed, wotsChainBits, wotsCCount)
	sum := 0
	for _, d := range digits {
		sum += d
	}
	if sum != wotsCConstantSum {
		return nil, false
	}
	return digits, true
}

func wotsCChainIter(x []byte, start, stop int, pkSeed []byte, height int, index uint64, chain int) []byte {
	for link := start; link < stop; link++ {
		x = F(pkSeed, wotsCHash(byte(height), index, chain, link), x)
	}
	return x
}

func wotsCLinks(stops []int, skSeed, pkSeed []byte, height int, index uint64, shape, depth byte) []byte {
	out := make([]byte, 0, wotsCChainsSize)
	for i, stop := range stops {
		x := PRF(pkSeed, skSeed, wotsCPrf(byte(height), index, shape, depth, i))
		out = append(out, wotsCChainIter(x, 0, stop, pkSeed, height, index, i)...)
	}
	return out
}

func wotsCPubkeyGen(skSeed, pkSeed []byte, height int, index uint64, shape, depth byte) []byte {
	stops := make([]int, wotsCCount)
	for i := range stops {
		stops[i] = wotsChainEnd
	}
	ends := wotsCLinks(stops, skSeed, pkSeed, height, index, shape, depth)
	return TSf(pkSeed, wotsCPk(byte(height), index), ends)
}

func wotsCSign(digest, skSeed, pkSeed []byte, height int, index uint64, shape, depth byte) ([]byte, error) {
	for counter := 0; counter < 1<<16; counter++ {
		digits, ok := wotsCMapDigest(pkSeed, digest, height, index, uint16(counter))
		if ok {
			out := make([]byte, 0, 2+wotsCChainsSize)
			out = append(out, byte(counter>>8), byte(counter))
			out = append(out, wotsCLinks(digits, skSeed, pkSeed, height, index, shape, depth)...)
			return out, nil
		}
	}
	return nil, fmt.Errorf("%w: no counter gives the required digit sum", ErrBadSignature)
}

// wotsCPubkeyFromSig returns nil if the counter does not give the required
// digit sum.
func wotsCPubkeyFromSig(signature, digest, pkSeed []byte, height int, index uint64) []byte {
	digits, ok := wotsCMapDigest(pkSeed, digest, height, index, binary.BigEndian.Uint16(signature[:2]))
	if !ok {
		return nil
	}
	ends := make([]byte, 0, wotsCChainsSize)
	for i, start := range digits {
		ends = append(ends, wotsCChainIter(word(signature[2:], i), start, wotsChainEnd, pkSeed, height, index, i)...)
	}
	return TSf(pkSeed, wotsCPk(byte(height), index), ends)
}

// fxmssNode builds the stateful tree node at height. A balanced tree has all
// its leaves at the given depth. An unbalanced one has a leaf at index 1 of
// every level below the root, and a last one at index 0 of the deepest.
func fxmssNode(skSeed []byte, index uint64, height int, pkSeed []byte, shape, depth byte) []byte {
	if fxmssHeight-height == int(depth) || (shape == fxmssShapeUnbalanced && index == 1) {
		return wotsCPubkeyGen(skSeed, pkSeed, height, index, shape, depth)
	}
	left := fxmssNode(skSeed, 2*index, height-1, pkSeed, shape, depth)
	right := fxmssNode(skSeed, 2*index+1, height-1, pkSeed, shape, depth)
	children := make([]byte, 0, 2*wordSize)
	children = append(children, left...)
	children = append(children, right...)
	return H(pkSeed, fxmssTree(byte(height), index), children)
}

func fxmssSign(digest, skSeed []byte, index uint64, height int, pkSeed []byte, shape, depth byte) ([]byte, error) {
	wots, err := wotsCSign(digest, skSeed, pkSeed, height, index, shape, depth)
	if err != nil {
		return nil, err
	}
	out := wots
	for z := 0; z < fxmssHeight-height; z++ {
		out = append(out, fxmssNode(skSeed, (index>>uint(z))^1, height+z, pkSeed, shape, depth)...)
	}
	return out, nil
}

// fxmssPubkeyFromSig returns nil if the counter gives the wrong digit sum.
func fxmssPubkeyFromSig(signature, digest, pkSeed []byte, index uint64, height int) []byte {
	leaf := wotsCPubkeyFromSig(signature, digest, pkSeed, height, index)
	if leaf == nil {
		return nil
	}
	path := signature[2+wotsCChainsSize:]
	return merkleRoot(pkSeed, leaf, index, path, func(z int, i uint64) address {
		return fxmssTree(byte(height+z), i)
	})
}

func leafIndexSize(depth int) int {
	if depth > fxmssIndexBits {
		depth = fxmssIndexBits
	}
	return ceilBytes(depth)
}

// ---------------------------------------------------------------------------
// SHRINCS
// ---------------------------------------------------------------------------

// Keygen derives the 82-byte secret key and 48-byte public key from 48 bytes
// of seed and the stateful tree's shape and depth. The stateless root is always
// built; the stateful root's cost is tiny (at most 256 WOTS keys).
func Keygen(seed []byte, shape, depth byte) (seckey, pubkey []byte, err error) {
	greatest := byte(0)
	switch shape {
	case fxmssShapeUnbalanced:
		greatest = fxmssHeight
	case fxmssShapeBalanced:
		greatest = fxmssIndexBits
	}
	if len(seed) != SeedSize || depth < 1 || depth > greatest || depth > fxmssHeight {
		return nil, nil, ErrBadSeed
	}
	skSeed, pkSeed := seed[:wordSize], seed[2*wordSize:3*wordSize]
	slRoot := xmssNode(skSeed, 0, sphxXMSSHeight, pkSeed, sphxLayerCount-1, 0)
	sfRoot := fxmssNode(skSeed, 0, fxmssHeight, pkSeed, shape, depth)
	seckey = make([]byte, 0, SecretKeySize)
	seckey = append(seckey, seed...)
	seckey = append(seckey, slRoot...)
	seckey = append(seckey, shape, depth)
	seckey = append(seckey, sfRoot...)
	return seckey, PublicKeyFromSecretKey(seckey), nil
}

// PublicKeyFromSecretKey returns the 48-byte public half of a secret key. It
// does not check that the roots are the ones the seeds derive; callers
// importing an untrusted key file should compare this against a Keygen
// re-derivation, as the note's chapter 13 requires.
func PublicKeyFromSecretKey(seckey []byte) []byte {
	if len(seckey) != SecretKeySize {
		return nil
	}
	out := make([]byte, 0, PublicKeySize)
	out = append(out, seckey[2*wordSize:4*wordSize]...)
	out = append(out, seckey[66:]...)
	return out
}

// sfLeafSelect returns the height and index of the stateful leaf for
// signature number state, or ok=false if the tree is used up.
func sfLeafSelect(shape, depth byte, state uint64) (height int, index uint64, ok bool) {
	if shape == fxmssShapeBalanced {
		if depth < 64 && state >= uint64(1)<<depth {
			return 0, 0, false
		}
		return fxmssHeight - int(depth), state, true
	}
	if state < uint64(depth) {
		return fxmssHeight - int(state) - 1, 1, true
	}
	if state == uint64(depth) {
		return fxmssHeight - int(depth), 0, true
	}
	return 0, 0, false
}

// Sign signs message under ctx. A nil state selects the stateless mode, the
// only mode safe without durable state; optRand is used only there, and nil
// optRand makes the signature deterministic (opt_rand = pk_seed). A non-nil
// state selects the stateful leaf for that signature number; the caller must
// never use the same state twice. SignStateful is the typed wrapper.
func Sign(message, ctx, seckey []byte, state *uint64, optRand []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("%w: context is longer than 255 bytes", ErrBadSignature)
	}
	if len(seckey) != SecretKeySize {
		return nil, ErrBadKey
	}
	skSeed, skPrf, pkSeed, slRoot := word(seckey, 0), word(seckey, 1), word(seckey, 2), word(seckey, 3)
	shape, depth, sfRoot := seckey[64], seckey[65], seckey[66:]
	if state == nil {
		sig := slhDSASign(append(append([]byte(nil), sfRoot...), message...), ctx, skSeed, skPrf, pkSeed, slRoot, optRand)
		return append([]byte{StatelessHeight}, sig...), nil
	}
	height, index, ok := sfLeafSelect(shape, depth, *state)
	if !ok {
		return nil, ErrNoState
	}
	encoded := encodeMessage(ctx, append(append([]byte(nil), slRoot...), message...))
	R := PRFMsgSf(skPrf, pkSeed, byte(height), index, encoded)
	digest := HMsgSf(R, pkSeed, sfRoot, byte(height), index, encoded)
	fx, err := fxmssSign(digest, skSeed, index, height, pkSeed, shape, depth)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+wordSize+leafIndexSize(fxmssHeight-height)+len(fx))
	out = append(out, byte(height))
	out = append(out, R...)
	out = append(out, toBytes(index, leafIndexSize(fxmssHeight-height))...)
	out = append(out, fx...)
	return out, nil
}

// SignStateless produces a stateless signature. optRand may be nil for the
// deterministic (and, with ideal hashes, proved-forgery-resistant) variant.
func SignStateless(message, ctx, seckey, optRand []byte) ([]byte, error) {
	return Sign(message, ctx, seckey, nil, optRand)
}

// SignStateful produces a signature from one stateful leaf. It is exposed for
// vector and research use; a b10coin account must not use it because nothing
// on chain can stop two signatures from sharing a state.
func SignStateful(message, ctx, seckey []byte, state uint64) ([]byte, error) {
	return Sign(message, ctx, seckey, &state, nil)
}

// Verify checks a SHRINCS signature of either mode against pubkey. A nil or
// over-long context, a malformed length, or a wrong root yields false; it never
// panics on untrusted input.
func Verify(message, signature, ctx, pubkey []byte) bool {
	if len(ctx) > 255 || len(pubkey) != PublicKeySize || len(signature) == 0 {
		return false
	}
	pkSeed, slRoot, sfRoot := pubkey[:wordSize], pubkey[wordSize:2*wordSize], pubkey[2*wordSize:]
	height := int(signature[0])
	if height == StatelessHeight {
		return slhDSAVerify(append(append([]byte(nil), sfRoot...), message...), signature[1:], ctx, pkSeed, slRoot)
	}
	depth := fxmssHeight - height
	start := 17 + leafIndexSize(depth)
	if len(signature) != start+2+wotsCChainsSize+wordSize*depth {
		return false
	}
	R := signature[1:17]
	index := fromBytes(signature[17:start])
	if depth < 64 && index >= uint64(1)<<depth {
		return false
	}
	digest := HMsgSf(R, pkSeed, sfRoot, byte(height), index, encodeMessage(ctx, append(append([]byte(nil), slRoot...), message...)))
	root := fxmssPubkeyFromSig(signature[start:], digest, pkSeed, index, height)
	return root != nil && bytes.Equal(root, sfRoot)
}

// VerifyStateless accepts only a well-formed stateless signature (first byte
// 255) with a 5,777-byte body. It is the verifier a blockchain account should
// use: the stateful mode's safety depends on signer-side state that no
// transaction can prove.
func VerifyStateless(message, signature, ctx, pubkey []byte) bool {
	if len(signature) != StatelessSignatureSize || signature[0] != StatelessHeight {
		return false
	}
	return Verify(message, signature, ctx, pubkey)
}

// compile-time guard that the derived sizes match the constants above.
var (
	_ = [sphxSignatureSize - (StatelessSignatureSize - 1)]byte{}
)
