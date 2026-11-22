package authn

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// Sentinel errors — wrapped with fmt.Errorf("...: %w", ...) by VerifyChain so a caller can
// errors.Is against the class of failure without parsing message text.
var (
	ErrEmptyChain       = errors.New("authn: empty chain")
	ErrBadSignature     = errors.New("authn: signature does not verify")
	ErrExpired          = errors.New("authn: assertion expired")
	ErrNotYetValid      = errors.New("authn: assertion not yet valid")
	ErrBrokenChain      = errors.New("authn: chain link digest mismatch")
	ErrRootHasPrevious  = errors.New("authn: chain root must not have a PrevDigest")
	ErrLinkMissingPrev  = errors.New("authn: non-root assertion missing PrevDigest")
	ErrAudienceMismatch = errors.New("authn: final assertion's audience does not match")
	ErrScopeExpansion   = errors.New("authn: link's scope is not a subset of its parent's")
	ErrNoContentBinding = errors.New("authn: assertion carries no ContentDigest to verify against")
	ErrContentMismatch  = errors.New("authn: request body does not match the assertion's ContentDigest")
)

// Identity is what VerifyChain hands back on success: the original caller (Root), the full
// delegation path (Path, root through the presenting component inclusive), and the chain's
// effective Scope for authorization/audit use.
type Identity struct {
	Root  ed25519.PublicKey   // Chain[0].Issuer — who this call is ultimately on behalf of
	Path  []ed25519.PublicKey // Issuer of every link, in order — Path[0] == Root
	Scope []string            // the last link's Scope — nil means unrestricted
}

// VerifyChain checks every signature, every hash link, every expiry window against now, that
// each link's Scope narrows (never broadens) its parent's, and — if audience is non-empty —
// that the chain's LAST assertion names it (the check a component makes on an inbound call: "was
// this chain actually presented to me, or is it being replayed against the wrong recipient").
// Earlier links' Audience values are each component's own record of who they signed for and are
// not re-checked here.
//
// The scope-narrowing check is re-derived independently here, not just trusted from Extend — a
// hand-crafted Assertion that skipped Extend must not be able to claim a broader scope than its
// parent granted.
//
// VerifyChain proves the chain is internally consistent, unexpired, and non-broadening. It does
// NOT decide whether Root or any Path entry is allowed to do what it's asking — that's the call
// site's job (see TrustedAuthenticator for a policy-carrying wrapper).
func VerifyChain(chain Chain, audience string, now time.Time) (*Identity, error) {
	if len(chain) == 0 {
		return nil, ErrEmptyChain
	}

	var prevDigest []byte
	var parentScope []string
	path := make([]ed25519.PublicKey, 0, len(chain))
	for i, a := range chain {
		if i == 0 && a.PrevDigest != nil {
			return nil, ErrRootHasPrevious
		}
		if i > 0 && len(a.PrevDigest) == 0 {
			return nil, fmt.Errorf("%w (link %d)", ErrLinkMissingPrev, i)
		}
		if i > 0 && !bytes.Equal(a.PrevDigest, prevDigest) {
			return nil, fmt.Errorf("%w (link %d)", ErrBrokenChain, i)
		}
		if !ed25519.Verify(a.Issuer, a.signingBytes(), a.Signature) {
			return nil, fmt.Errorf("%w (link %d)", ErrBadSignature, i)
		}
		if now.Before(a.IssuedAt) {
			return nil, fmt.Errorf("%w (link %d)", ErrNotYetValid, i)
		}
		if now.After(a.ExpiresAt) {
			return nil, fmt.Errorf("%w (link %d)", ErrExpired, i)
		}
		if i > 0 && parentScope != nil && !isSubset(a.Scope, parentScope) {
			return nil, fmt.Errorf("%w (link %d)", ErrScopeExpansion, i)
		}
		parentScope = a.Scope

		digest, err := a.Digest()
		if err != nil {
			return nil, err // unreachable: signature just verified above implies non-empty
		}
		prevDigest = digest
		path = append(path, a.Issuer)
	}

	if audience != "" && chain[len(chain)-1].Audience != audience {
		return nil, ErrAudienceMismatch
	}

	return &Identity{Root: path[0], Path: path, Scope: parentScope}, nil
}

// VerifyContentDigest checks that body actually hashes to link's ContentDigest — the RFC
// 9421-style binding check the receiving side of a call makes against the LAST link of a
// verified Chain, to catch a request whose body was swapped after the auth header was attached.
// Returns ErrNoContentBinding if link was never bound to any payload (Options.Body was nil when
// it was signed) — that's a distinct outcome from a real mismatch, since plenty of calls
// legitimately don't bind content and callers should be able to tell the two apart.
func VerifyContentDigest(link *Assertion, body []byte) error {
	if link.ContentDigest == nil {
		return ErrNoContentBinding
	}
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], link.ContentDigest) {
		return ErrContentMismatch
	}
	return nil
}
