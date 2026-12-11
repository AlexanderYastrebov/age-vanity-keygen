// Package mlkem contains a trimmed down ML-KEM-768 key generation that computes
// only a prefix of the encapsulation key.
//
// field.go is taken from the Go standard library crypto/internal/fips140/mlkem
// (without sampling functions that are reimplemented here to reuse state).
package mlkem

import (
	"crypto/sha3"
	"encoding/binary"
)

const (
	// k is ML-KEM-768 module dimension.
	k = 3

	// MaxPrefixSize is the size of t̂[0] encoding, the longest supported prefix.
	MaxPrefixSize = encodingSize12
)

// PrefixGenerator generates a prefix of ML-KEM-768 encapsulation key
// for a hybrid (MLKEM768-X25519) key seed.
//
// It computes only the part of t̂ = Â∘ŝ + ê that is covered by the prefix.
// The generator keeps all state and buffers and is not safe for concurrent use.
// Generate does not allocate.
type PrefixGenerator struct {
	// Bytes is the generated prefix, valid until the next call to Generate.
	Bytes []byte

	ncoef int // number of coefficients of t̂[0] to compute, even

	shake256 *sha3.SHAKE
	shake128 *sha3.SHAKE
	sha3512  *sha3.SHA3

	d   [32]byte
	g   [64]byte
	cbd [64 * 2]byte // η = 2
	ij  [2]byte
	kb  [1]byte // module dimension k, a domain separator
	s   [k]nttElement
	e   nttElement
	a   nttElement
	t   nttElement
	out [MaxPrefixSize + 3]byte
}

// ValidPrefix reports whether any ML-KEM-768 encapsulation key can start with
// the given bit prefix (the first bits bits of prefix, most significant bit first).
//
// The encapsulation key encodes 12-bit coefficients (little-endian packed) that are
// always reduced modulo q = 3329, so e.g. a coefficient can not be 0xD01 or above.
// A search for a prefix that fixes a coefficient to such value never terminates.
func ValidPrefix(prefix []byte, bits int) bool {
	bits = min(bits, len(prefix)*8)
	for i := 0; i < n && 12*i < bits; i++ {
		// Smallest value of coefficient i consistent with the known bits.
		var v uint16
		for b := range 12 {
			p := 12*i + b // bit position in the little-endian encoding
			byteIdx, bitPos := p/8, p%8
			if byteIdx*8+(7-bitPos) >= bits { // unknown bit
				continue
			}
			v |= uint16(prefix[byteIdx]>>bitPos&1) << b
		}
		if v >= q {
			return false
		}
	}
	return true
}

// NewPrefixGenerator returns a generator for prefixes of n bytes, 1 <= n <= 384.
func NewPrefixGenerator(n int) *PrefixGenerator {
	if n < 1 || n > MaxPrefixSize {
		panic("mlkem: invalid prefix size")
	}
	ncoef := (n*8 + 11) / 12
	ncoef += ncoef % 2 // base case multiplication works on coefficient pairs

	g := &PrefixGenerator{
		ncoef:    ncoef,
		shake256: sha3.NewSHAKE256(),
		shake128: sha3.NewSHAKE128(),
		sha3512:  sha3.New512(),
	}
	g.kb[0] = k
	g.Bytes = g.out[:n]
	return g
}

// Generate computes the prefix of the ML-KEM-768 encapsulation key for the
// 32-byte hybrid KEM seed. The result is available in g.Bytes.
//
// It follows hpke hybridKEM.NewPrivateKey and FIPS 203, Algorithm 13 (K-PKE.KeyGen).
func (g *PrefixGenerator) Generate(seed []byte) {
	// d is the first 32 bytes of SHAKE256(seed), the ML-KEM seed is d || z.
	g.shake256.Reset()
	g.shake256.Write(seed)
	g.shake256.Read(g.d[:])

	g.sha3512.Reset()
	g.sha3512.Write(g.d[:])
	g.sha3512.Write(g.kb[:1]) // Module dimension as a domain separator.
	G := g.sha3512.Sum(g.g[:0])
	ρ, σ := G[:32], G[32:]

	var N byte
	for i := range g.s {
		g.s[i] = ntt(g.samplePolyCBD(σ, N))
		N++
	}
	g.e = ntt(g.samplePolyCBD(σ, N))

	// t[0] = e[0] + Σ A[0][j] ◦ s[j], limited to the first ncoef coefficients.
	ncoef := g.ncoef
	copy(g.t[:ncoef], g.e[:ncoef])
	for j := range g.s {
		g.sampleNTTPrefix(ρ, byte(j), 0)
		s := &g.s[j]
		for i := 0; i < ncoef; i += 2 {
			a0, a1 := g.a[i], g.a[i+1]
			b0, b1 := s[i], s[i+1]
			g.t[i] = fieldAdd(g.t[i], fieldAddMul(a0, b0, fieldMul(a1, b1), gammas[i/2]))
			g.t[i+1] = fieldAdd(g.t[i+1], fieldAddMul(a0, b1, a1, b0))
		}
	}

	// ByteEncode12 of the first ncoef coefficients.
	out := g.out[:]
	for i := 0; i < ncoef; i += 2 {
		x := uint32(g.t[i]) | uint32(g.t[i+1])<<12
		out[0] = uint8(x)
		out[1] = uint8(x >> 8)
		out[2] = uint8(x >> 16)
		out = out[3:]
	}
}

// samplePolyCBD draws a ringElement from the Dη distribution, η = 2,
// according to FIPS 203, Algorithm 8 and Definition 4.3.
func (g *PrefixGenerator) samplePolyCBD(σ []byte, b byte) ringElement {
	g.ij[0] = b
	g.shake256.Reset()
	g.shake256.Write(σ)
	g.shake256.Write(g.ij[:1])
	g.shake256.Read(g.cbd[:])

	// SamplePolyCBD simply draws four (2η) bits for each coefficient, and adds
	// the first two and subtracts the last two.
	var f ringElement
	for i := 0; i < n; i += 2 {
		b := g.cbd[i/2]
		b_7, b_6, b_5, b_4 := b>>7, b>>6&1, b>>5&1, b>>4&1
		b_3, b_2, b_1, b_0 := b>>3&1, b>>2&1, b>>1&1, b&1
		f[i] = fieldSub(fieldElement(b_0+b_1), fieldElement(b_2+b_3))
		f[i+1] = fieldSub(fieldElement(b_4+b_5), fieldElement(b_6+b_7))
	}
	return f
}

// sampleNTTPrefix draws the first ncoef coefficients of g.a from the XOF
// stream, according to FIPS 203, Algorithm 7. Coefficients are the same as
// the first ones of the full sampleNTT(ρ, jj, ii).
func (g *PrefixGenerator) sampleNTTPrefix(ρ []byte, jj, ii byte) {
	g.ij[0], g.ij[1] = jj, ii
	g.shake128.Reset()
	g.shake128.Write(ρ)
	g.shake128.Write(g.ij[:])

	// SampleNTT draws 12 bits at a time, interprets them in little-endian,
	// and rejects values not lower than q. See stdlib sampleNTT for details.
	var j int        // index into a
	var buf [24]byte // buffered reads from the XOF
	off := len(buf)  // index into buf, starts in a "buffer fully consumed" state
	for {
		if off >= len(buf) {
			g.shake128.Read(buf[:])
			off = 0
		}
		d1 := binary.LittleEndian.Uint16(buf[off:]) & 0b1111_1111_1111
		d2 := binary.LittleEndian.Uint16(buf[off+1:]) >> 4
		off += 3
		if d1 < q {
			g.a[j] = fieldElement(d1)
			j++
		}
		if j >= g.ncoef {
			break
		}
		if d2 < q {
			g.a[j] = fieldElement(d2)
			j++
		}
		if j >= g.ncoef {
			break
		}
	}
}
