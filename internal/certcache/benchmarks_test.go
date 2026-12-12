package certcache

import (
	"fmt"
	"testing"
	"time"
)

func benchCache(b *testing.B) *Cache {
	b.Helper()
	c, err := New("", 512, 24*time.Hour)
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	return c
}

func BenchmarkLeafForHit(b *testing.B) {
	c := benchCache(b)
	if _, err := c.leafFor("api.github.com"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.leafFor("api.github.com"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLeafForMiss(b *testing.B) {
	c := benchCache(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		host := fmt.Sprintf("host-%d.example.com", i)
		if _, err := c.leafFor(host); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkClientCertForHit(b *testing.B) {
	c := benchCache(b)
	if _, err := c.ClientCertFor("agent-h"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.ClientCertFor("agent-h"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLeafForConcurrentHit(b *testing.B) {
	c := benchCache(b)
	if _, err := c.leafFor("api.github.com"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := c.leafFor("api.github.com"); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
