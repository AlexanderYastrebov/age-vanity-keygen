package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"math/big"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/hpke"

	"github.com/AlexanderYastrebov/age-vanity-keygen/internal/bech32"
	"github.com/AlexanderYastrebov/age-vanity-keygen/internal/mlkem"
	"github.com/AlexanderYastrebov/vanity25519"
)

type identity interface {
	String() string
	Recipient() string
}

type timing struct {
	prefix   string
	elapsed  time.Duration
	attempts uint64
}

type x25519identity struct {
	key *ecdh.PrivateKey
}

// Recipient returns the public X25519Recipient value corresponding to i.
func (i *x25519identity) Recipient() string {
	s, _ := bech32.Encode("age", i.key.PublicKey().Bytes())
	return s
}

// String returns the Bech32 private key encoding of i.
func (i *x25519identity) String() string {
	s, _ := bech32.Encode("AGE-SECRET-KEY-", i.key.Bytes())
	return strings.ToUpper(s)
}

// generateX25519Identity randomly generates a new X25519Identity with recipient prefix.
// prefix can not contain character '1'. It is transformed to lower case,
// characters 'b', 'i' and 'o' are replaced for '6', '7' and '0' respectively.
func generateX25519Identity(prefix string) (identity, *timing, error) {
	prefix, prefixBytes, bits, err := decodePrefix("age", prefix)
	if err != nil {
		return nil, nil, err
	}

	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	start := time.Now()
	offset, attempts := searchParallel(k.PublicKey().Bytes(), vanity25519.HasPrefixBits(prefixBytes, bits))
	elapsed := time.Since(start)

	vk, err := vanity25519.Add(k.Bytes(), offset)
	if err != nil {
		return nil, nil, err
	}
	k, _ = ecdh.X25519().NewPrivateKey(vk)
	if err != nil {
		return nil, nil, err
	}
	return &x25519identity{k}, &timing{prefix, elapsed, attempts}, nil
}

func decodePrefix(hrp, prefix string) (string, []byte, int, error) {
	if len(prefix) == 0 {
		return "", nil, 0, fmt.Errorf("empty prefix")
	}

	prefix = strings.ToLower(prefix)
	prefix = strings.TrimPrefix(prefix, hrp+"1")
	if strings.Contains(prefix, "1") {
		return "", nil, 0, fmt.Errorf("prefix can not contain \"1\"")
	}
	// map bech32 missing [bio] into [670]
	prefix = strings.ReplaceAll(prefix, "b", "6")
	prefix = strings.ReplaceAll(prefix, "i", "7")
	prefix = strings.ReplaceAll(prefix, "o", "0")
	prefix = hrp + "1" + prefix

	phrp, prefixBytes, bits, err := bech32.DecodePrefix(prefix)
	if err != nil {
		return "", nil, 0, fmt.Errorf("malformed public key prefix: %w", err)
	}
	if phrp != hrp {
		return "", nil, 0, fmt.Errorf("malformed public key prefix human-readable part: %q", phrp)
	}
	return prefix, prefixBytes, bits, nil
}

func searchParallel(startPublicKey []byte, test func([]byte) bool) (*big.Int, uint64) {
	var result atomic.Pointer[big.Int]

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var attemptsTotal atomic.Uint64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			attempts := vanity25519.Search(ctx, startPublicKey, randBigInt(), 4096, test, func(_ []byte, offset *big.Int) {
				if result.CompareAndSwap(nil, offset) {
					cancel()
				}
			})
			attemptsTotal.Add(attempts)
		})
	}
	wg.Wait()

	return result.Load(), attemptsTotal.Load()
}

func randBigInt() *big.Int {
	var buf [8]byte
	rand.Read(buf[:])
	return new(big.Int).SetBytes(buf[:])
}

type hybridIdentity struct {
	key hpke.PrivateKey
}

// Recipient returns the public HybridRecipient value corresponding to i.
func (i *hybridIdentity) Recipient() string {
	s, _ := bech32.Encode("age1pq", i.key.PublicKey().Bytes())
	return s
}

// String returns the Bech32 private key encoding of i.
func (i *hybridIdentity) String() string {
	b, _ := i.key.Bytes()
	s, _ := bech32.Encode("AGE-SECRET-KEY-PQ-", b)
	return strings.ToUpper(s)
}

func generateHybridIdentity(prefix string) (identity, *timing, error) {
	prefix, prefixBytes, bits, err := decodePrefix("age1pq", prefix)
	if err != nil {
		return nil, nil, err
	}

	// The recipient is ML-KEM-768 encapsulation key followed by X25519 public key,
	// so any practical prefix only depends on the beginning of ML-KEM key (t̂[0]).
	// Search over the K-PKE key prefix only and skip X25519 completely.
	n := (bits + 7) / 8
	if n > mlkem.MaxPrefixSize {
		return nil, nil, fmt.Errorf("prefix is too long")
	}
	if !mlkem.ValidPrefix(prefixBytes, bits) {
		return nil, nil, fmt.Errorf("prefix %q is impossible: ML-KEM public key coefficients are below 3329, try a different prefix", prefix)
	}
	hasPrefix := vanity25519.HasPrefixBits(prefixBytes, bits)

	start := time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var attemptsTotal atomic.Uint64
	var result atomic.Pointer[hpke.PrivateKey]

	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			g := mlkem.NewPrefixGenerator(n)

			seed := make([]byte, 32)
			rand.Read(seed)
			incSeed := func() {
				for i, b := range seed {
					if b != 0xff {
						seed[i]++
						break
					} else {
						seed[i] = 0
					}
				}
			}
			var attempts uint64
			for ctx.Err() == nil {
				attempts++
				incSeed()

				g.Generate(seed)
				if hasPrefix(g.Bytes) {
					k, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
					if err != nil || !hasPrefix(k.PublicKey().Bytes()) {
						continue
					}
					result.CompareAndSwap(nil, &k)
					cancel()
					break
				}
			}
			attemptsTotal.Add(attempts)
		})
	}
	wg.Wait()
	elapsed := time.Since(start)

	return &hybridIdentity{*result.Load()}, &timing{prefix, elapsed, attemptsTotal.Load()}, nil
}
