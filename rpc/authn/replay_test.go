package authn_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/authn"
)

const idemHeader = "Conduit-Idempotency-Key"

func signedHeader(t *testing.T, priv ed25519.PrivateKey, ttl time.Duration, scope []string, idemKey string) http.Header {
	t.Helper()
	a, err := authn.New(priv, "svc", ttl, authn.Options{Scope: scope})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := http.Header{}
	if err := authn.Attach(h, authn.Chain{a}); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if idemKey != "" {
		h.Set(idemHeader, idemKey)
	}
	return h
}

func TestReplay_SecondPresentationRefused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc", Replay: authn.NewReplayCache(10)}
	h := signedHeader(t, priv, time.Minute, nil, "")

	if _, err := auth.Authenticate(context.Background(), h); err != nil {
		t.Fatalf("first: %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), h); !errors.Is(err, authn.ErrReplayed) {
		t.Fatalf("second = %v, want ErrReplayed", err)
	}
}

func TestReplay_DistinctNoncesAccepted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc", Replay: authn.NewReplayCache(10)}
	for i := 0; i < 5; i++ {
		if _, err := auth.Authenticate(context.Background(), signedHeader(t, priv, time.Minute, nil, "")); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
}

func TestReplay_NilCacheLeavesReplayAllowed(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc"}
	h := signedHeader(t, priv, time.Minute, nil, "")
	for i := 0; i < 2; i++ {
		if _, err := auth.Authenticate(context.Background(), h); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
}

func TestReplay_ExpiryFreesEntries(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	cache := authn.NewReplayCache(2)
	now := time.Now().Add(time.Second) // after the IssuedAt of assertions signed below
	auth := &authn.TrustedAuthenticator{Audience: "svc", Replay: cache, Clock: func() time.Time { return now }}

	for i := 0; i < 2; i++ {
		if _, err := auth.Authenticate(context.Background(), signedHeader(t, priv, time.Minute, nil, "")); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}
	if _, err := auth.Authenticate(context.Background(), signedHeader(t, priv, time.Minute, nil, "")); !errors.Is(err, authn.ErrReplayCacheFull) {
		t.Fatalf("over capacity = %v, want ErrReplayCacheFull", err)
	}
	if got := cache.Len(now); got != 2 {
		t.Fatalf("Len = %d, want 2", got)
	}

	now = now.Add(2 * time.Minute)
	if got := cache.Len(now); got != 0 {
		t.Fatalf("Len after expiry = %d, want 0", got)
	}
	if _, err := auth.Authenticate(context.Background(), signedHeader(t, priv, 10*time.Minute, nil, "")); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

func TestReplay_SameNonceDifferentIssuersIndependent(t *testing.T) {
	_, privA, _ := ed25519.GenerateKey(nil)
	_, privB, _ := ed25519.GenerateKey(nil)
	cache := authn.NewReplayCache(10)
	now := time.Now()
	a, _ := authn.New(privA, "svc", time.Minute, authn.Options{})
	b, _ := authn.New(privB, "svc", time.Minute, authn.Options{})
	b.Nonce = a.Nonce
	if err := cache.Admit(a, now); err != nil {
		t.Fatal(err)
	}
	if err := cache.Admit(b, now); err != nil {
		t.Fatalf("other issuer, same nonce: %v", err)
	}
}

func TestReplay_ConcurrentSingleWinner(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc", Replay: authn.NewReplayCache(1000)}
	h := signedHeader(t, priv, time.Minute, nil, "")

	var wins, replays atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := auth.Authenticate(context.Background(), h)
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, authn.ErrReplayed):
				replays.Add(1)
			}
		}()
	}
	// Distinct requests in parallel as well.
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := auth.Authenticate(context.Background(), signedHeader(t, priv, time.Minute, nil, "")); err != nil {
				t.Errorf("distinct: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || replays.Load() != 63 {
		t.Fatalf("wins=%d replays=%d, want 1 and 63", wins.Load(), replays.Load())
	}
}

func TestIdempotency_MatchAccepted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc", IdempotencyHeader: idemHeader}
	h := signedHeader(t, priv, time.Minute, []string{"method=x", "idem=k1"}, "k1")
	if _, err := auth.Authenticate(context.Background(), h); err != nil {
		t.Fatalf("match: %v", err)
	}
}

func TestIdempotency_MismatchRefused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc", IdempotencyHeader: idemHeader}
	cases := map[string]http.Header{
		"different key":    signedHeader(t, priv, time.Minute, []string{"idem=k1"}, "k2"),
		"header missing":   signedHeader(t, priv, time.Minute, []string{"idem=k1"}, ""),
		"entry missing":    signedHeader(t, priv, time.Minute, []string{"method=x"}, "k1"),
		"duplicate entry":  signedHeader(t, priv, time.Minute, []string{"idem=k1", "idem=k2"}, "k1"),
		"unrestricted+key": signedHeader(t, priv, time.Minute, nil, "k1"),
	}
	for name, h := range cases {
		if _, err := auth.Authenticate(context.Background(), h); !errors.Is(err, authn.ErrIdempotencyMismatch) {
			t.Errorf("%s: err = %v, want ErrIdempotencyMismatch", name, err)
		}
	}
}

func TestIdempotency_UnkeyedCallAccepted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc", IdempotencyHeader: idemHeader}
	if _, err := auth.Authenticate(context.Background(), signedHeader(t, priv, time.Minute, []string{"method=x"}, "")); err != nil {
		t.Fatalf("unkeyed: %v", err)
	}
}

func TestIdempotency_MismatchDoesNotConsumeNonce(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	auth := &authn.TrustedAuthenticator{Audience: "svc", IdempotencyHeader: idemHeader, Replay: authn.NewReplayCache(10)}
	h := signedHeader(t, priv, time.Minute, []string{"idem=k1"}, "bad")
	if _, err := auth.Authenticate(context.Background(), h); !errors.Is(err, authn.ErrIdempotencyMismatch) {
		t.Fatalf("got %v", err)
	}
	h.Set(idemHeader, "k1")
	if _, err := auth.Authenticate(context.Background(), h); err != nil {
		t.Fatalf("corrected retry: %v", err)
	}
}
