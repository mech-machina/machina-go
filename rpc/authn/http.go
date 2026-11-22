package authn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Header is the header name a Chain travels on — set on outbound requests via Attach, read on
// inbound requests via TrustedAuthenticator (wired into rpc.Authenticator, so consumers never
// touch this constant directly except in tests).
const Header = "Machina-Auth-Chain"

// wireAssertion is Assertion's JSON transport shape: byte fields as base64, timestamps as
// RFC3339Nano — kept separate from Assertion itself so JSON's field-name/zero-value handling
// never has a say in what Signature actually covers (signingBytes owns that, unconditionally).
//
// Scope deliberately has no `omitempty`: encoding/json already renders a nil slice as `null` and
// a non-nil empty slice as `[]`, and that distinction is meaningful (nil = unrestricted, `[]` =
// restricted to nothing) — omitempty would collapse the empty-but-restricted case into "field
// absent," indistinguishable from nil on decode.
type wireAssertion struct {
	Issuer        string   `json:"issuer"`
	Audience      string   `json:"audience,omitempty"`
	IssuedAt      string   `json:"issued_at"`
	ExpiresAt     string   `json:"expires_at"`
	Nonce         string   `json:"nonce"`
	PrevDigest    string   `json:"prev_digest,omitempty"`
	Scope         []string `json:"scope"`
	ContentDigest string   `json:"content_digest,omitempty"`
	Signature     string   `json:"signature"`
}

// Attach sets chain on header, replacing any chain already present. Use it on the outbound side
// of a call — New's result wrapped in a length-1 Chain, or Extend's result, either way.
func Attach(header http.Header, chain Chain) error {
	wire := make([]wireAssertion, len(chain))
	for i, a := range chain {
		wire[i] = wireAssertion{
			Issuer:        base64.StdEncoding.EncodeToString(a.Issuer),
			Audience:      a.Audience,
			IssuedAt:      a.IssuedAt.Format(rfc3339Nano),
			ExpiresAt:     a.ExpiresAt.Format(rfc3339Nano),
			Nonce:         base64.StdEncoding.EncodeToString(a.Nonce[:]),
			PrevDigest:    base64.StdEncoding.EncodeToString(a.PrevDigest),
			Scope:         a.Scope,
			ContentDigest: base64.StdEncoding.EncodeToString(a.ContentDigest),
			Signature:     base64.StdEncoding.EncodeToString(a.Signature),
		}
	}
	body, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("authn: encoding chain: %w", err)
	}
	header.Set(Header, base64.RawURLEncoding.EncodeToString(body))
	return nil
}

// ChainFromHeader reads back what Attach wrote. Returns (nil, nil) if header carries no chain —
// callers distinguish "no auth presented" (still subject to whatever the Authenticator does
// with a nil chain) from a malformed one (a real error).
func ChainFromHeader(header http.Header) (Chain, error) {
	raw := header.Get(Header)
	if raw == "" {
		return nil, nil
	}
	body, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("authn: decoding header: %w", err)
	}
	var wire []wireAssertion
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, fmt.Errorf("authn: decoding chain: %w", err)
	}
	chain := make(Chain, len(wire))
	for i, w := range wire {
		a := &Assertion{Audience: w.Audience, Scope: w.Scope}
		var decodeErr error
		if a.Issuer, decodeErr = decodeB64(w.Issuer); decodeErr != nil {
			return nil, fmt.Errorf("authn: link %d issuer: %w", i, decodeErr)
		}
		if a.IssuedAt, decodeErr = time.Parse(rfc3339Nano, w.IssuedAt); decodeErr != nil {
			return nil, fmt.Errorf("authn: link %d issued_at: %w", i, decodeErr)
		}
		if a.ExpiresAt, decodeErr = time.Parse(rfc3339Nano, w.ExpiresAt); decodeErr != nil {
			return nil, fmt.Errorf("authn: link %d expires_at: %w", i, decodeErr)
		}
		nonce, decodeErr := decodeB64(w.Nonce)
		if decodeErr != nil || len(nonce) != len(a.Nonce) {
			return nil, fmt.Errorf("authn: link %d nonce: invalid", i)
		}
		copy(a.Nonce[:], nonce)
		if w.PrevDigest != "" {
			if a.PrevDigest, decodeErr = decodeB64(w.PrevDigest); decodeErr != nil {
				return nil, fmt.Errorf("authn: link %d prev_digest: %w", i, decodeErr)
			}
		}
		if w.ContentDigest != "" {
			if a.ContentDigest, decodeErr = decodeB64(w.ContentDigest); decodeErr != nil {
				return nil, fmt.Errorf("authn: link %d content_digest: %w", i, decodeErr)
			}
		}
		if a.Signature, decodeErr = decodeB64(w.Signature); decodeErr != nil {
			return nil, fmt.Errorf("authn: link %d signature: %w", i, decodeErr)
		}
		chain[i] = a
	}
	return chain, nil
}

const rfc3339Nano = time.RFC3339Nano

// contextKey is unexported so no other package can collide with it.
type contextKey struct{}

// WithIdentity attaches the Identity rpc.Authenticator recovered from the inbound request onto
// ctx — a Handler implementation reads it back via FromContext to decide what the effective
// caller may do, and to build the Chain it presents on any onward call (Extend against the
// inbound Chain, not just this Identity, so the onward call carries the full inbound path —
// see NewAuthenticator, which stashes the Chain itself for that purpose too).
func WithIdentity(ctx context.Context, id *Identity, chain Chain) context.Context {
	return context.WithValue(ctx, contextKey{}, &inbound{Identity: id, Chain: chain})
}

type inbound struct {
	Identity *Identity
	Chain    Chain
}

// FromContext returns the Identity and Chain rpc.NewAuthInterceptor verified for the current
// call, if any. ok is false for a call the Authenticator admitted without a chain (e.g. a
// no-op/permissive Authenticator, or an Authenticator that allows anonymous calls).
func FromContext(ctx context.Context) (id *Identity, chain Chain, ok bool) {
	v, ok := ctx.Value(contextKey{}).(*inbound)
	if !ok || v == nil {
		return nil, nil, false
	}
	return v.Identity, v.Chain, true
}

func decodeB64(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(s)
}
