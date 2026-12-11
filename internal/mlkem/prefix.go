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

	// Only the first ncoef NTT coefficients of sampled polynomials are needed.
	// They are computed in two stages instead of the full NTT, see nttPrefix.
	//
	// The first ncoef/2 coefficient pairs of NTT are the leaves 0..npairs-1 of the
	// NTT tree, which are descendants of the leftmost node at the level with
	// leaves 0..nfold-1 (nfold is the smallest power of two >= npairs).
	// That node corresponds to the modulus X^(2⋅nfold) - c, c = γ₀^nfold.
	npairs int
	nfold  int
	wt     [128]uint64 // wt[m] = cⁱ mod q, i = m / nfold
	bias   int32       // 2 Σᵢ cⁱ, see nttPrefix
	gpow   []uint32    // gpow[p*nfold+i] = γₚⁱ mod q, p < npairs, i < nfold
	acc    [128]uint64
	fold   [256]fieldElement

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

	g.npairs = ncoef / 2
	g.nfold = 1
	for g.nfold < g.npairs {
		g.nfold *= 2
	}

	c := fieldElement(1) // c = γ₀^nfold
	for range g.nfold {
		c = fieldMul(c, gammas[0])
	}
	x := fieldElement(1)
	for i := range 128 / g.nfold {
		for j := range g.nfold {
			g.wt[g.nfold*i+j] = uint64(x)
		}
		g.bias += 2 * int32(x)
		x = fieldMul(x, c)
	}

	g.gpow = make([]uint32, g.npairs*g.nfold)
	for p := range g.npairs {
		x := fieldElement(1)
		for i := range g.nfold {
			g.gpow[p*g.nfold+i] = uint32(x)
			x = fieldMul(x, gammas[p])
		}
	}
	return g
}

// cbdPair maps a byte of PRF output to the samples of the two coefficients it
// encodes, see cbdValue: the even coefficient (low nibble) in the low 32 bits
// and the odd coefficient (high nibble) in the high 32 bits. Samples are shifted
// by +2 to be non-negative, which allows to pack two products into one
// multiplication.
var cbdPair = func() (t [256]uint64) {
	for c := range 256 {
		t[c] = uint64(cbdValue[c&15]+2) | uint64(cbdValue[c>>4]+2)<<32
	}
	return
}()

// cbdValue maps 4 bits to the Dη (η = 2) sample: the sum of the lower two bits
// minus the sum of the upper two bits.
var cbdValue = [16]int32{0, 1, 1, 2, -1, 0, 0, 1, -1, 0, 0, 1, -2, -1, -1, 0}

// nttPrefix sets the first ncoef coefficients of dst to the NTT of the polynomial
// sampled from PRF(σ, b) (FIPS 203, Algorithms 8 and 9).
//
// Pair p of NTT coefficients is f mod (X² - γₚ), see FIPS 203, Section 4.3.
// It is computed in two stages:
//
//  1. fold f modulo X^(2⋅nfold) - c: fold[j] = Σᵢ f[j + 2⋅nfold⋅i] cⁱ.
//     Every sample is used once, i.e. this takes 128 multiplications (two
//     samples per multiplication) for any prefix length.
//  2. fold mod (X² - γₚ) for needed p: Σᵢ fold[2i] γₚⁱ and Σᵢ fold[2i+1] γₚⁱ,
//     i < nfold. This works because X² ≡ γₚ modulo the leaf and the leaf is
//     a divisor of X^(2⋅nfold) - c.
//
// Samples are in [-2, 2] and are shifted by +2 so that each product (f+2)⋅cⁱ
// is non-negative and a sum of 128 of them is < 2³², i.e. the two halves of
// a 64-bit accumulator do not interfere. The shift is subtracted afterwards:
// Σ (f+2)cⁱ - 2 Σ cⁱ = Σ f cⁱ.
func (g *PrefixGenerator) nttPrefix(dst *nttElement, σ []byte, b byte) {
	g.prf(σ, b)

	nfold := g.nfold
	acc := &g.acc
	clear(acc[:nfold])
	mask := nfold - 1
	for m, c := range g.cbd[:128] {
		acc[(m&mask)&127] += cbdPair[c] * g.wt[m]
	}
	for j, a := range acc[:nfold] {
		g.fold[2*j] = reduceSigned(int32(uint32(a)) - g.bias)
		g.fold[2*j+1] = reduceSigned(int32(a>>32) - g.bias)
	}

	// Products are < q², a sum of 128 of them is < 2³¹.
	for p := range g.npairs {
		gpow := g.gpow[p*nfold : p*nfold+nfold]
		var even, odd uint32
		for i, x := range gpow {
			even += uint32(g.fold[2*i]) * x
			odd += uint32(g.fold[2*i+1]) * x
		}
		dst[2*p] = fieldElement(even % q)
		dst[2*p+1] = fieldElement(odd % q)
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
