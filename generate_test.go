package main

import "testing"

func BenchmarkGenerateHybridIdentity(b *testing.B) {
	b.ReportAllocs()
	var attempts uint64
	for b.Loop() {
		_, t, _ := generateHybridIdentity("23")
		attempts += t.attempts
	}
	b.ReportMetric(float64(attempts)/float64(b.N), "attempts/op")
}
