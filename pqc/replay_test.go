package pqc

import (
	"sync"
	"testing"
	"time"
)

func TestReplaySeenRejectsDuplicate(t *testing.T) {
	r := NewReplaySeen()
	id := []byte("exchange-id-0001")
	if err := r.CheckAndRemember(id); err != nil {
		t.Fatal(err)
	}
	if err := r.CheckAndRemember(id); err == nil {
		t.Fatal("expected duplicate exchange id to be rejected")
	}
}

func TestReplaySeenAcceptsAfterTTL(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := NewReplaySeen()
	r.ttl = time.Minute
	r.now = func() time.Time { return now }

	id := []byte("exchange-id-0002")
	if err := r.CheckAndRemember(id); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := r.CheckAndRemember(id); err != nil {
		t.Fatalf("expired exchange id should be accepted again: %v", err)
	}
}

func TestReplaySeenCapEvictsOldestOnly(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := NewReplaySeen()
	r.max = 2
	r.ttl = time.Hour
	r.now = func() time.Time { return now }

	if err := r.CheckAndRemember([]byte("id-a")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := r.CheckAndRemember([]byte("id-b")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := r.CheckAndRemember([]byte("id-c")); err != nil {
		t.Fatal(err)
	}
	if err := r.CheckAndRemember([]byte("id-b")); err == nil {
		t.Fatal("recent id-b should still be remembered after cap eviction")
	}
	if err := r.CheckAndRemember([]byte("id-c")); err == nil {
		t.Fatal("recent id-c should still be remembered after cap eviction")
	}
	if err := r.CheckAndRemember([]byte("id-a")); err != nil {
		t.Fatalf("oldest id-a should have been evicted: %v", err)
	}
}

func TestReplaySeenConcurrentAccess(t *testing.T) {
	r := NewReplaySeen()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := []byte{byte(n), 1, 2, 3}
			_ = r.CheckAndRemember(id)
			_ = r.CheckAndRemember(id)
		}(i)
	}
	wg.Wait()
}
