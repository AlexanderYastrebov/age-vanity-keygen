package mlkem

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"filippo.io/hpke"
)

func testSeed(i uint64) []byte {
	seed := make([]byte, 32)
	binary.LittleEndian.PutUint64(seed, i*0x9e3779b97f4a7c15+1)
	binary.LittleEndian.PutUint64(seed[8:], i)
	return seed
}

func TestPrefixGenerator(t *testing.T) {
	for _, n := range []int{1, 2, 3, 4, 5, 6, 7, 8, 16, 100, 383, 384} {
		g := NewPrefixGenerator(n)
		for i := range uint64(1024) {
			seed := testSeed(i)

			g.Generate(seed)

			k, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
			if err != nil {
				t.Fatal(err)
			}
			want := k.PublicKey().Bytes()[:n]
			if len(g.Bytes) != n || !bytes.Equal(g.Bytes, want) {
				t.Fatalf("n=%d seed=%x:\n got %x\nwant %x", n, seed, g.Bytes, want)
			}
		}
	}
}

func TestPrefixGeneratorReuse(t *testing.T) {
	// Results must not depend on the generator state left by previous calls.
	g := NewPrefixGenerator(8)
	g.Generate(testSeed(1))
	first := bytes.Clone(g.Bytes)
	g.Generate(testSeed(2))
	g.Generate(testSeed(1))
	if !bytes.Equal(g.Bytes, first) {
		t.Fatalf("got %x, want %x", g.Bytes, first)
	}
}

func TestValidPrefix(t *testing.T) {
	// Real keys must always be valid prefixes of themselves for any bit length.
	g := NewPrefixGenerator(16)
	for i := range uint64(50) {
		g.Generate(testSeed(i))
		for bits := 0; bits <= 16*8; bits++ {
			if !ValidPrefix(g.Bytes, bits) {
				t.Fatalf("seed %d: key prefix %x rejected for bits=%d", i, g.Bytes, bits)
			}
		}
	}

	for _, tc := range []struct {
		prefix []byte
		bits   int
		valid  bool
	}{
		{nil, 0, true},
		{[]byte{0xef, 0x7b, 0xd0}, 15, true},  // age1pq1aaa
		{[]byte{0xef, 0x7b, 0xd0}, 20, false}, // age1pq1aaaa: coefficient 1 is at least 0xd07 >= q
		{[]byte{0x01, 0x0d}, 16, false},       // coefficient 0 is 0xd01 == q
		{[]byte{0x00, 0x0d}, 16, true},        // coefficient 0 is 0xd00 == q-1
		{[]byte{0x00, 0x0d}, 12, true},        // only 8 bits of coefficient 0 known...
		{[]byte{0x00, 0xf0}, 12, true},        // ...so unknown bits can be zeroed
		{[]byte{0xff}, 8, true},               // coefficient 0 low 8 bits only
	} {
		if got := ValidPrefix(tc.prefix, tc.bits); got != tc.valid {
			t.Errorf("ValidPrefix(%x, %d) = %v, want %v", tc.prefix, tc.bits, got, tc.valid)
		}
	}
}

func TestPrefixGeneratorNoAllocs(t *testing.T) {
	g := NewPrefixGenerator(8)
	seed := testSeed(1)
	if allocs := testing.AllocsPerRun(100, func() { g.Generate(seed) }); allocs != 0 {
		t.Errorf("got %v allocs, want 0", allocs)
	}
}

func BenchmarkPrefixGenerator(b *testing.B) {
	for _, n := range []int{4, 8, 384} {
		b.Run("n="+strconv.Itoa(n), func(b *testing.B) {
			g := NewPrefixGenerator(n)
			seed := testSeed(1)
			b.ReportAllocs()
			for b.Loop() {
				seed[0]++
				g.Generate(seed)
			}
		})
	}
}

// BenchmarkHybridNewPrivateKey is the baseline: full hybrid key generation.
func BenchmarkHybridNewPrivateKey(b *testing.B) {
	seed := testSeed(1)
	b.ReportAllocs()
	for b.Loop() {
		seed[0]++
		k, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
		if err != nil {
			b.Fatal(err)
		}
		_ = k.PublicKey().Bytes()
	}
}
