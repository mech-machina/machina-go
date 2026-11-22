package authn

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Assertion is one signed link in a Chain: "Issuer claims this, intended for Audience, valid
// until ExpiresAt" — and, for every link but the chain's root, "...building on the assertion
// whose digest is PrevDigest." Signature is Issuer's Ed25519 signature over every other field's
// canonical encoding (signingBytes), so an Assertion is self-contained: a verifier needs nothing
// but Issuer's public key (which the caller supplies) to check it.
type Assertion struct {
	Issuer    ed25519.PublicKey // the signer's identity — a client's or a component's wallet key
	Audience  string            // the intended recipient's identity (a2a.ServiceID) — empty means unrestricted
	IssuedAt  time.Time
	ExpiresAt time.Time
	Nonce     [16]byte // caller-chosen; this package doesn't dedupe, a consumer wanting literal
	// replay protection reads it against its own store — see doc.go
	PrevDigest []byte // Digest() of the previous Assertion in the chain; nil for the chain's root

	// Scope is what this link (and, transitively, any link built on it) is allowed to do — nil
	// means unrestricted. Once a chain sets a non-nil Scope, every later link's Scope MUST be a
	// subset of it (VerifyChain enforces this): a forwarding hop can narrow authority, exactly
	// like a macaroon caveat or a biscuit block, but can never broaden it or drop back to
	// unrestricted. Sorted on Sign so equal sets always produce identical signed bytes.
	Scope []string

	// ContentDigest, if set, is sha256 of the specific request payload this link's presentation
	// accompanies — set via Options.Body on New/Extend. It binds THIS call's auth to THIS call's
	// body (an auth header valid for one payload can't be replayed against a swapped one — see
	// VerifyContentDigest); it does not, and cannot, say anything about any other link's payload
	// in a multi-hop chain, since each hop makes its own onward call with its own body.
	ContentDigest []byte

	Signature []byte // Issuer's signature over signingBytes()
}

// Chain is an ordered delegation path: Chain[0] is the root (the original caller), each
// subsequent Assertion vouches for the call one hop further. A single-element Chain is just "a
// component authenticating as itself" — the normal case for a call that doesn't carry any
// client identity.
type Chain []*Assertion

// Options bundles New/Extend's optional inputs. The zero value means "no scope restriction, no
// content binding" — today's simplest case (a component authenticating as itself) needs none of
// this.
type Options struct {
	// Scope, if non-nil, is what this link asserts — see Assertion.Scope. On Extend, passing
	// nil means "don't narrow further, forward the parent's scope unchanged"; passing a non-nil
	// slice narrows to (at most) that set and MUST be a subset of the parent's Scope once the
	// parent has one.
	Scope []string

	// Body, if non-nil, is the exact outgoing request payload this link accompanies —
	// sha256(Body) is signed into the Assertion as ContentDigest. Pass the same bytes the
	// receiving side will actually parse; VerifyContentDigest re-hashes what it received and
	// compares.
	Body []byte
}

// New builds and signs the chain's root Assertion — the "outside client authenticates itself"
// case, and also what a component uses when it is NOT carrying any inbound caller's identity
// (calling onward purely as itself).
func New(priv ed25519.PrivateKey, audience string, ttl time.Duration, opts Options) (*Assertion, error) {
	return sign(priv, audience, ttl, nil, opts)
}

// Extend appends one Assertion, signed by priv, onto prev — the "component authenticates to
// another component, carrying the original client's auth forward" case. Call it with the Chain
// this component received (after verifying it — see VerifyChain) to produce the Chain it
// presents on its own outbound call; the recipient sees every prior link plus this one.
//
// opts.Scope narrows (or, if nil, inherits unchanged) what the chain permits from here on —
// Extend enforces the same narrowing invariant VerifyChain later re-checks, so a caller finds
// out immediately if it tried to broaden rather than restrict.
func Extend(prev Chain, priv ed25519.PrivateKey, audience string, ttl time.Duration, opts Options) (Chain, error) {
	if len(prev) == 0 {
		return nil, errors.New("authn: cannot extend an empty chain")
	}
	parentScope := prev[len(prev)-1].Scope
	effectiveScope, err := narrow(parentScope, opts.Scope)
	if err != nil {
		return nil, err
	}
	opts.Scope = effectiveScope

	digest, err := prev[len(prev)-1].Digest()
	if err != nil {
		return nil, err
	}
	next, err := sign(priv, audience, ttl, digest, opts)
	if err != nil {
		return nil, err
	}
	out := make(Chain, len(prev)+1)
	copy(out, prev)
	out[len(prev)] = next
	return out, nil
}

// narrow computes the scope a new link ends up with, given its parent's scope and what the new
// link itself requested: nil request = inherit parent unchanged; otherwise the request must be
// a subset of a non-nil parent (a nil parent is unrestricted, so anything is a valid first
// restriction). Shared by Extend (so a caller building a bad chain fails fast) and VerifyChain
// (so a hand-crafted Assertion that skipped Extend can't cheat the invariant).
func narrow(parent, requested []string) ([]string, error) {
	if requested == nil {
		return parent, nil
	}
	if parent != nil && !isSubset(requested, parent) {
		return nil, ErrScopeExpansion
	}
	sorted := make([]string, len(requested))
	copy(sorted, requested)
	sort.Strings(sorted)
	return sorted, nil
}

func isSubset(sub, super []string) bool {
	allowed := make(map[string]struct{}, len(super))
	for _, s := range super {
		allowed[s] = struct{}{}
	}
	for _, s := range sub {
		if _, ok := allowed[s]; !ok {
			return false
		}
	}
	return true
}

func sign(priv ed25519.PrivateKey, audience string, ttl time.Duration, prevDigest []byte, opts Options) (*Assertion, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("authn: invalid private key size %d", len(priv))
	}
	now := time.Now().UTC()
	a := &Assertion{
		Issuer:     priv.Public().(ed25519.PublicKey),
		Audience:   audience,
		IssuedAt:   now,
		ExpiresAt:  now.Add(ttl),
		PrevDigest: prevDigest,
		Scope:      opts.Scope,
	}
	if _, err := rand.Read(a.Nonce[:]); err != nil {
		return nil, fmt.Errorf("authn: generating nonce: %w", err)
	}
	if opts.Body != nil {
		sum := sha256.Sum256(opts.Body)
		a.ContentDigest = sum[:]
	}
	a.Signature = ed25519.Sign(priv, a.signingBytes())
	return a, nil
}

// Digest is the value the NEXT Assertion in a chain links to via PrevDigest — a hash over this
// Assertion's full wire content (its signature included), so a chain can't be spliced: linking
// to Digest() commits to one specific signed Assertion, not just to its claimed fields.
func (a *Assertion) Digest() ([]byte, error) {
	if len(a.Signature) == 0 {
		return nil, errors.New("authn: cannot digest an unsigned assertion")
	}
	h := sha256.New()
	h.Write(a.signingBytes())
	h.Write(a.Signature)
	sum := h.Sum(nil)
	return sum, nil
}

// signingBytes is the canonical, order-fixed encoding Signature covers. Length-prefixing every
// variable-length field rules out the classic ambiguity (e.g. audience="ab"+nonce vs
// audience="a"+"b"-prefixed-nonce hashing the same) without needing a general-purpose encoder.
func (a *Assertion) signingBytes() []byte {
	var buf []byte
	buf = appendLenPrefixed(buf, a.Issuer)
	buf = appendLenPrefixed(buf, []byte(a.Audience))
	buf = appendUint64(buf, uint64(a.IssuedAt.UnixNano()))
	buf = appendUint64(buf, uint64(a.ExpiresAt.UnixNano()))
	buf = appendLenPrefixed(buf, a.Nonce[:])
	buf = appendLenPrefixed(buf, a.PrevDigest)
	buf = appendScope(buf, a.Scope)
	buf = appendLenPrefixed(buf, a.ContentDigest)
	return buf
}

func appendLenPrefixed(buf, field []byte) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(field)))
	buf = append(buf, length[:]...)
	return append(buf, field...)
}

func appendUint64(buf []byte, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return append(buf, b[:]...)
}

// appendScope encodes Scope distinctly from "no scope" (nil): a count of -1 (as uint32 max)
// marks nil so signingBytes can't confuse an unrestricted Assertion with one restricted to zero
// capabilities — those are different claims (see Assertion.Scope).
func appendScope(buf []byte, scope []string) []byte {
	if scope == nil {
		return appendUint64(buf, ^uint64(0))
	}
	buf = appendUint64(buf, uint64(len(scope)))
	for _, s := range scope {
		buf = appendLenPrefixed(buf, []byte(s))
	}
	return buf
}
