package authn

import (
	"container/heap"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	// ErrReplayed means the presented link's (Issuer, Nonce) was already admitted and has not yet
	// expired: the request is a replay.
	ErrReplayed = errors.New("authn: assertion nonce already used")
	// ErrReplayCacheFull means the cache holds MaxEntries unexpired nonces. It fails closed: an
	// unrecordable nonce is refused rather than admitted unchecked.
	ErrReplayCacheFull = errors.New("authn: replay cache full")
	// ErrIdempotencyMismatch means the idempotency key on the request is not the one the
	// assertion's "idem=" scope entry signed (absent on one side, different, or entry repeated).
	ErrIdempotencyMismatch = errors.New("authn: idempotency key does not match the assertion's idem scope entry")
)

// IdempotencyScopePrefix prefixes the Scope entry that carries a signed idempotency key
// ("idem=<key>"). A signer sets it on a keyed call; VerifyIdempotencyKey reads it.
const IdempotencyScopePrefix = "idem="

// DefaultReplayCacheEntries is the capacity NewReplayCache uses when given a non-positive one.
const DefaultReplayCacheEntries = 100_000

// ReplayCache refuses an Assertion whose (Issuer, Nonce) it has already admitted. Each entry
// lives until the assertion's own ExpiresAt, the latest moment VerifyChain would still accept
// it, so a nonce is remembered exactly as long as replaying it could succeed. Memory is bounded
// by the capacity given to NewReplayCache. It is safe for concurrent use. Share one cache
// across everything that verifies for the same Audience.
type ReplayCache struct {
	mu   sync.Mutex
	max  int
	seen map[replayKey]struct{}
	exp  expiryHeap
}

type replayKey struct {
	issuer string
	nonce  [16]byte
}

type replayEntry struct {
	key replayKey
	at  time.Time
}

// NewReplayCache returns an empty cache holding at most maxEntries unexpired nonces;
// maxEntries <= 0 means DefaultReplayCacheEntries.
func NewReplayCache(maxEntries int) *ReplayCache {
	if maxEntries <= 0 {
		maxEntries = DefaultReplayCacheEntries
	}
	return &ReplayCache{max: maxEntries, seen: make(map[replayKey]struct{})}
}

// Admit records link's nonce, or returns ErrReplayed if it is already recorded, or
// ErrReplayCacheFull if there is no room. Call it only for a link VerifyChain has accepted (the
// signature proves the Issuer, so an attacker cannot fill the cache with others' nonces), and on
// the chain's last link: earlier links are legitimately forwarded many times.
func (c *ReplayCache) Admit(link *Assertion, now time.Time) error {
	key := replayKey{issuer: string(link.Issuer), nonce: link.Nonce}
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.exp) > 0 && now.After(c.exp[0].at) {
		delete(c.seen, heap.Pop(&c.exp).(replayEntry).key)
	}
	if _, dup := c.seen[key]; dup {
		return ErrReplayed
	}
	if len(c.seen) >= c.max {
		return ErrReplayCacheFull
	}
	c.seen[key] = struct{}{}
	heap.Push(&c.exp, replayEntry{key: key, at: link.ExpiresAt})
	return nil
}

// Len reports how many unexpired nonces are held as of now.
func (c *ReplayCache) Len(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.exp) > 0 && now.After(c.exp[0].at) {
		delete(c.seen, heap.Pop(&c.exp).(replayEntry).key)
	}
	return len(c.seen)
}

type expiryHeap []replayEntry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(replayEntry)) }
func (h *expiryHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	*h = old[:n-1]
	return e
}

// VerifyIdempotencyKey checks that key (the request's idempotency header value; "" if absent)
// equals link's single "idem=" Scope entry. A link with no such entry matches only an empty key.
// Anything else, including a key with no signed entry, a signed entry with no key, or two
// entries, returns ErrIdempotencyMismatch.
func VerifyIdempotencyKey(link *Assertion, key string) error {
	signed, n := "", 0
	for _, s := range link.Scope {
		if v, ok := strings.CutPrefix(s, IdempotencyScopePrefix); ok {
			signed = v
			n++
		}
	}
	switch {
	case n > 1:
		return fmt.Errorf("%w (%d entries)", ErrIdempotencyMismatch, n)
	case n == 0 && key == "":
		return nil
	case n == 0 || signed != key:
		return ErrIdempotencyMismatch
	}
	return nil
}
