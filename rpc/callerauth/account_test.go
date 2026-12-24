package callerauth_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/mech-machina/machina-go/rpc/callerauth"
)

const namedAccount callerauth.Account = "00112233445566778899aabbccddeeff00112233"

// TestSign_NamedAccount pins the version 2 layout: the v1 fields under the v2 tag, then the account.
func TestSign_NamedAccount(t *testing.T) {
	pub, priv := newKey(t)
	r := sampleRequest()
	r.Account = namedAccount
	h := mustSign(priv, r)

	sig, err := base64.RawURLEncoding.DecodeString(h.Signature)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("x"))
	msg := frame(
		[]byte("machina-request-v2"), []byte("aud"), []byte("POST"), []byte("/p.v1.S/M"),
		sum[:], []byte("1700000000"), []byte("n1"), []byte(namedAccount),
	)
	if !ed25519.Verify(pub, msg, sig) {
		t.Error("signature does not verify over the documented version 2 message")
	}
	if h.Account != namedAccount {
		t.Errorf("Account = %q, want %q", h.Account, namedAccount)
	}
	if got := mustSign(priv, sampleRequest()).Account; got != "" {
		t.Errorf("unnamed request signed with Account %q", got)
	}
}

// TestSign_RefusesBadAccount pins that Sign refuses an account that is not 40 lowercase hex characters.
func TestSign_RefusesBadAccount(t *testing.T) {
	_, priv := newKey(t)
	for name, account := range map[string]callerauth.Account{
		"short":     namedAccount[:39],
		"long":      namedAccount + "0",
		"uppercase": callerauth.Account(strings.ToUpper(string(namedAccount))),
		"not hex":   callerauth.Account(strings.Repeat("g", 40)),
	} {
		t.Run(name, func(t *testing.T) {
			r := sampleRequest()
			r.Account = account
			if h, err := callerauth.Sign(priv, r); !errors.Is(err, callerauth.ErrInvalidArgument) {
				t.Errorf("Sign = %+v, %v; want ErrInvalidArgument", h, err)
			}
		})
	}
}

// TestHeaders_SetAccount pins that Set writes the account header once when named, removes a stale one when not, and that a token leaves it out.
func TestHeaders_SetAccount(t *testing.T) {
	_, priv := newKey(t)
	r := sampleRequest()
	r.Account = namedAccount
	named := mustSign(priv, r)

	hdr := http.Header{}
	hdr.Add(callerauth.HeaderAccount, "stale")
	hdr.Add(callerauth.HeaderAccount, "staler")
	named.Set(hdr)
	if got := hdr.Values("Machina-Account"); len(got) != 1 || got[0] != string(namedAccount) {
		t.Errorf("Machina-Account = %q, want exactly %q", got, namedAccount)
	}
	mustSign(priv, sampleRequest()).Set(hdr)
	if got := hdr.Values("Machina-Account"); len(got) != 0 {
		t.Errorf("Machina-Account = %q after an unnamed Set, want none", got)
	}
	if parts := strings.Split(named.Token(), " "); len(parts) != 5 {
		t.Errorf("token has %d values, want 5", len(parts))
	}
}
