package authn_test

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/authn"
)

// TestExternalClient_DirectCall covers requirement 1: an outside client signs its own root
// Assertion and a component verifies it — no delegation involved.
func TestExternalClient_DirectCall(t *testing.T) {
	clientPub, clientPriv, _ := ed25519.GenerateKey(nil)

	root, err := authn.New(clientPriv, "trusted-relay-pool", time.Minute, authn.Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	chain := authn.Chain{root}

	header := http.Header{}
	if err := authn.Attach(header, chain); err != nil {
		t.Fatalf("Attach: %v", err)
	}

	// The receiving component's side: read it back off the header exactly as
	// TrustedAuthenticator.Authenticate does internally, then verify.
	got, err := authn.ChainFromHeader(header)
	if err != nil {
		t.Fatalf("ChainFromHeader: %v", err)
	}
	id, err := authn.VerifyChain(got, "trusted-relay-pool", time.Now())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !id.Root.Equal(clientPub) {
		t.Fatalf("Root = %x, want %x", id.Root, clientPub)
	}
	if len(id.Path) != 1 {
		t.Fatalf("Path length = %d, want 1", len(id.Path))
	}
}

// TestComponentToComponent_CarriesClientAuth covers requirement 2: component A verifies an
// inbound client chain, then extends it before calling component B — B recovers BOTH the
// original client's identity and the fact that A vouched for the call.
func TestComponentToComponent_CarriesClientAuth(t *testing.T) {
	clientPub, clientPriv, _ := ed25519.GenerateKey(nil)
	aPub, aPriv, _ := ed25519.GenerateKey(nil)

	// Client -> A.
	root, err := authn.New(clientPriv, "component-a", time.Minute, authn.Options{})
	if err != nil {
		t.Fatalf("client New: %v", err)
	}
	inboundHeader := http.Header{}
	if err := authn.Attach(inboundHeader, authn.Chain{root}); err != nil {
		t.Fatalf("Attach: %v", err)
	}

	aAuth := &authn.TrustedAuthenticator{Audience: "component-a"}
	ctx, err := aAuth.Authenticate(context.Background(), inboundHeader)
	if err != nil {
		t.Fatalf("A authenticating client: %v", err)
	}
	_, inboundChain, ok := authn.FromContext(ctx)
	if !ok {
		t.Fatalf("FromContext: no identity stashed")
	}

	// A -> B, carrying the client's chain forward plus A's own vouching link.
	outbound, err := authn.Extend(inboundChain, aPriv, "component-b", time.Minute, authn.Options{})
	if err != nil {
		t.Fatalf("Extend: %v", err)
	}
	outboundHeader := http.Header{}
	if err := authn.Attach(outboundHeader, outbound); err != nil {
		t.Fatalf("Attach: %v", err)
	}

	// B's side.
	bAuth := &authn.TrustedAuthenticator{Audience: "component-b"}
	bCtx, err := bAuth.Authenticate(context.Background(), outboundHeader)
	if err != nil {
		t.Fatalf("B authenticating A's forwarded call: %v", err)
	}
	bID, _, ok := authn.FromContext(bCtx)
	if !ok {
		t.Fatalf("FromContext at B: no identity stashed")
	}
	if !bID.Root.Equal(clientPub) {
		t.Fatalf("B's Root = %x, want original client %x", bID.Root, clientPub)
	}
	if len(bID.Path) != 2 || !bID.Path[1].Equal(aPub) {
		t.Fatalf("B's Path = %v, want [client, A]", bID.Path)
	}
}

// TestVerifyChain_RejectsTamperedLink proves the hash-chain linkage actually does something:
// splicing an assertion from a different chain (or altering a field) must fail verification.
func TestVerifyChain_RejectsTamperedLink(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	_, aPriv, _ := ed25519.GenerateKey(nil)
	_, otherPriv, _ := ed25519.GenerateKey(nil)

	root, _ := authn.New(clientPriv, "component-a", time.Minute, authn.Options{})
	chain, _ := authn.Extend(authn.Chain{root}, aPriv, "component-b", time.Minute, authn.Options{})

	// Splice in an unrelated root the second link never actually chained to.
	otherRoot, _ := authn.New(otherPriv, "component-a", time.Minute, authn.Options{})
	tampered := authn.Chain{otherRoot, chain[1]}

	if _, err := authn.VerifyChain(tampered, "component-b", time.Now()); err == nil {
		t.Fatalf("VerifyChain accepted a spliced chain")
	}
}

// TestVerifyChain_RejectsWrongAudience proves a chain presented to the wrong recipient is
// rejected — the final link's Audience must match.
func TestVerifyChain_RejectsWrongAudience(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	root, _ := authn.New(clientPriv, "component-a", time.Minute, authn.Options{})

	if _, err := authn.VerifyChain(authn.Chain{root}, "component-b", time.Now()); err == nil {
		t.Fatalf("VerifyChain accepted a chain addressed to a different audience")
	}
}

// TestVerifyChain_RejectsExpired proves ExpiresAt is actually enforced.
func TestVerifyChain_RejectsExpired(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	root, _ := authn.New(clientPriv, "component-a", time.Minute, authn.Options{})

	future := time.Now().Add(2 * time.Minute)
	if _, err := authn.VerifyChain(authn.Chain{root}, "component-a", future); err == nil {
		t.Fatalf("VerifyChain accepted an expired assertion")
	}
}

// TestScope_NarrowingAllowed proves a component CAN restrict what it forwards: A receives an
// unrestricted client chain but only ever needs "svc:query" downstream, so it narrows before
// calling B — B should see exactly that narrowed scope.
func TestScope_NarrowingAllowed(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	_, aPriv, _ := ed25519.GenerateKey(nil)

	root, _ := authn.New(clientPriv, "component-a", time.Minute, authn.Options{
		Scope: []string{"svc:query", "svc:admin"},
	})
	chain, err := authn.Extend(authn.Chain{root}, aPriv, "component-b", time.Minute, authn.Options{
		Scope: []string{"svc:query"},
	})
	if err != nil {
		t.Fatalf("Extend (narrowing): %v", err)
	}

	id, err := authn.VerifyChain(chain, "component-b", time.Now())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if len(id.Scope) != 1 || id.Scope[0] != "svc:query" {
		t.Fatalf("Scope = %v, want [svc:query]", id.Scope)
	}
}

// TestScope_InheritedUnchangedWhenNilRequested proves that Extend with a nil Scope forwards the
// parent's scope as-is (the ergonomic "just pass it along" case), not silently unrestrict it.
func TestScope_InheritedUnchangedWhenNilRequested(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	_, aPriv, _ := ed25519.GenerateKey(nil)

	root, _ := authn.New(clientPriv, "component-a", time.Minute, authn.Options{Scope: []string{"svc:query"}})
	chain, err := authn.Extend(authn.Chain{root}, aPriv, "component-b", time.Minute, authn.Options{})
	if err != nil {
		t.Fatalf("Extend: %v", err)
	}

	id, err := authn.VerifyChain(chain, "component-b", time.Now())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if len(id.Scope) != 1 || id.Scope[0] != "svc:query" {
		t.Fatalf("Scope = %v, want inherited [svc:query]", id.Scope)
	}
}

// TestScope_BroadeningRejectedByExtend proves Extend itself refuses to broaden a scope — a
// caller finds out immediately, not just when some downstream verifier eventually rejects it.
func TestScope_BroadeningRejectedByExtend(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	_, aPriv, _ := ed25519.GenerateKey(nil)

	root, _ := authn.New(clientPriv, "component-a", time.Minute, authn.Options{Scope: []string{"svc:query"}})
	_, err := authn.Extend(authn.Chain{root}, aPriv, "component-b", time.Minute, authn.Options{
		Scope: []string{"svc:query", "svc:admin"}, // svc:admin was never granted
	})
	if err == nil {
		t.Fatalf("Extend allowed broadening the scope")
	}
}

// TestScope_NarrowingToEmptyStaysRestricted proves that narrowing to zero capabilities
// (Options{Scope: []string{}}) produces a link restricted to nothing — not, via a nil/empty-slice
// mixup in narrow(), a link that comes out unrestricted. A verifier must be able to tell "may do
// nothing further" apart from "may do anything."
func TestScope_NarrowingToEmptyStaysRestricted(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	_, aPriv, _ := ed25519.GenerateKey(nil)

	root, _ := authn.New(clientPriv, "component-a", time.Minute, authn.Options{
		Scope: []string{"svc:query"},
	})
	chain, err := authn.Extend(authn.Chain{root}, aPriv, "component-b", time.Minute, authn.Options{
		Scope: []string{},
	})
	if err != nil {
		t.Fatalf("Extend (narrowing to empty): %v", err)
	}

	id, err := authn.VerifyChain(chain, "component-b", time.Now())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if id.Scope == nil {
		t.Fatalf("Scope = nil (unrestricted), want empty-but-restricted []string{}")
	}
	if len(id.Scope) != 0 {
		t.Fatalf("Scope = %v, want empty", id.Scope)
	}
}

// TestContentDigest_DetectsBodySwap proves the binding actually catches a swapped payload: a
// link signed over one body fails VerifyContentDigest against a different one, and succeeds
// against the original.
func TestContentDigest_DetectsBodySwap(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	body := []byte(`{"query":"find the widget"}`)

	link, err := authn.New(priv, "component-a", time.Minute, authn.Options{Body: body})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := authn.VerifyContentDigest(link, body); err != nil {
		t.Fatalf("VerifyContentDigest against the real body: %v", err)
	}
	if err := authn.VerifyContentDigest(link, []byte(`{"query":"find the OTHER widget"}`)); err == nil {
		t.Fatalf("VerifyContentDigest accepted a swapped body")
	}
}

// TestContentDigest_AbsentIsDistinguishable proves an Assertion never bound to any payload
// reports that distinctly from a real mismatch.
func TestContentDigest_AbsentIsDistinguishable(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	link, _ := authn.New(priv, "component-a", time.Minute, authn.Options{})

	err := authn.VerifyContentDigest(link, []byte("anything"))
	if err == nil || err != authn.ErrNoContentBinding {
		t.Fatalf("VerifyContentDigest = %v, want ErrNoContentBinding", err)
	}
}
