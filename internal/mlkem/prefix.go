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

	// Only the first ncoef NTT coefficients of sampled polynomials are needed
	// and they are computed directly as dot products with powers of γ,
	// see nttPrefix. This is much faster than the full NTT for short prefixes.
	pw     [][128]int32 // pw[p][m] = gammas[p]^m mod q
	lo, hi [128]int32   // even and odd coefficients of the sampled polynomial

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

	g.pw = make([][128]int32, g.ncoef/2)
	for p := range g.pw {
		x := fieldElement(1)
		for m := range g.pw[p] {
			g.pw[p][m] = int32(x)
			x = fieldMul(x, gammas[p])
		}
	}
	return g
}

// cbdValue maps 4 bits to the Dη (η = 2) sample: the sum of the lower two bits
// minus the sum of the upper two bits.
var cbdValue = [16]int32{0, 1, 1, 2, -1, 0, 0, 1, -1, 0, 0, 1, -2, -1, -1, 0}

// nttPrefix sets the first ncoef coefficients of dst to the NTT of the polynomial
// sampled by samplePolyCBD(σ, b).
func (g *PrefixGenerator) nttPrefix(dst *nttElement, σ []byte, b byte) {
	g.prf(σ, b)

	// Coefficients 2m and 2m+1 are the low and high nibbles of byte m.
	lo, hi := &g.lo, &g.hi
	for m, c := range g.cbd[:128] {
		lo[m] = cbdValue[c&15]
		hi[m] = cbdValue[c>>4]
	}

	// NTT coefficients 2p and 2p+1 are the polynomial modulo X² - γₚ, i.e.
	// Σ f[2m] γₚᵐ and Σ f[2m+1] γₚᵐ (FIPS 203, Section 4.3). Samples are small
	// so the sums fit into int32 without intermediate reductions.
	// Two values of p are processed at once to share loads of lo and hi.
	p := 0
	for ; p+1 < len(g.pw); p += 2 {
		pw0, pw1 := &g.pw[p], &g.pw[p+1]
		var even0, odd0, even1, odd1 int32
		for m := range pw0 {
			l, h := lo[m], hi[m]
			even0 += l * pw0[m]
			odd0 += h * pw0[m]
			even1 += l * pw1[m]
			odd1 += h * pw1[m]
		}
		dst[2*p] = reduceSigned(even0)
		dst[2*p+1] = reduceSigned(odd0)
		dst[2*p+2] = reduceSigned(even1)
		dst[2*p+3] = reduceSigned(odd1)
	}
	if p < len(g.pw) {
		pw := &g.pw[p]
		var even, odd int32
		for m := range pw {
			even += lo[m] * pw[m]
			odd += hi[m] * pw[m]
		}
		dst[2*p] = reduceSigned(even)
		dst[2*p+1] = reduceSigned(odd)
	}
}

// reduceSigned reduces a value -q*q < v < q*q modulo q.
func reduceSigned(v int32) fieldElement {
	r := v % q
	r += (r >> 31) & q
	return fieldElement(r)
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
		g.nttPrefix(&g.s[i], σ, N)
		N++
	}
	g.nttPrefix(&g.e, σ, N)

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

// prf fills g.cbd with PRF₂(σ, b) = SHAKE256(σ‖b, 8⋅64⋅η), η = 2.
func (g *PrefixGenerator) prf(σ []byte, b byte) {
	g.ij[0] = b
	g.shake256.Reset()
	g.shake256.Write(σ)
	g.shake256.Write(g.ij[:1])
	g.shake256.Read(g.cbd[:])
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
