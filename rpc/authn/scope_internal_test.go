package authn

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// TestVerifyChain_RejectsBroadeningEvenWithValidSignatures proves VerifyChain enforces the
// narrowing invariant itself, independent of Extend's own pre-check. It's a white-box (internal)
// test because building a validly-signed-but-broadening chain requires calling sign() directly
// with a Scope Extend would have refused — exactly what an attacker constructing wire bytes by
// hand (bypassing this package's Go API entirely) could do. If VerifyChain only trusted Extend
// to have enforced narrowing, this chain — real signatures, real chain linkage, illegally
// broader Scope — would pass.
func TestVerifyChain_RejectsBroadeningEvenWithValidSignatures(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(nil)
	_, aPriv, _ := ed25519.GenerateKey(nil)

	root, err := sign(clientPriv, "component-a", time.Minute, nil, Options{Scope: []string{"svc:query"}})
	if err != nil {
		t.Fatalf("sign root: %v", err)
	}
	digest, err := root.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	// Broader than root's Scope — sign() itself has no opinion on narrowing (only
	// Extend/narrow do), so this is a legitimately-signed, legitimately-linked, illegal chain.
	broadened, err := sign(aPriv, "component-b", time.Minute, digest, Options{
		Scope: []string{"svc:query", "svc:admin"},
	})
	if err != nil {
		t.Fatalf("sign broadened link: %v", err)
	}

	if _, err := VerifyChain(Chain{root, broadened}, "component-b", time.Now()); err == nil {
		t.Fatalf("VerifyChain accepted a chain that broadens scope via hand-signed links")
	}
}
