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

func TestPrefixGeneratorNoAllocs(t *testing.T) {
	g := NewPrefixGenerator(8)
	seed := testSeed(1)
	if allocs := testing.AllocsPerRun(100, func() { g.Generate(seed) }); allocs != 0 {
		t.Errorf("got %v allocs, want 0", allocs)
	}
}

func BenchmarkPrefixGenerator(b *testing.B) {
	for _, n := range []int{3, 8, 384} {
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
