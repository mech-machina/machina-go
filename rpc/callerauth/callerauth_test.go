package callerauth_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/callerauth"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// frame length-prefixes each field with 4 big-endian bytes, as the wire contract does.
func frame(fields ...[]byte) []byte {
	var out []byte
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

func sampleRequest() callerauth.Request {
	return callerauth.Request{
		Audience: "aud",
		Method:   "POST",
		Path:     "/p.v1.S/M",
		Body:     []byte("x"),
		Expiry:   time.Unix(1700000000, 0),
		Nonce:    "n1",
	}
}

// mustSign signs r, panicking on an error: the callers pass static, valid requests.
func mustSign(key ed25519.PrivateKey, r callerauth.Request) callerauth.Headers {
	h, err := callerauth.Sign(key, r)
	if err != nil {
		panic(err)
	}
	return h
}

// TestSign_Refuses pins that Sign returns an error, not a panic or a token the server would refuse, for a bad key, audience or nonce.
func TestSign_Refuses(t *testing.T) {
	_, priv := newKey(t)
	cases := map[string]struct {
		key    ed25519.PrivateKey
		mutate func(*callerauth.Request)
	}{
		"short key":        {priv[:10], func(*callerauth.Request) {}},
		"nil key":          {nil, func(*callerauth.Request) {}},
		"empty audience":   {priv, func(r *callerauth.Request) { r.Audience = "" }},
		"audience space":   {priv, func(r *callerauth.Request) { r.Audience = "a b" }},
		"audience too big": {priv, func(r *callerauth.Request) { r.Audience = strings.Repeat("a", 257) }},
		"empty nonce":      {priv, func(r *callerauth.Request) { r.Nonce = "" }},
		"nonce too long":   {priv, func(r *callerauth.Request) { r.Nonce = strings.Repeat("a", 65) }},
		"nonce alphabet":   {priv, func(r *callerauth.Request) { r.Nonce = "a+b" }},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			r := sampleRequest()
			tt.mutate(&r)
			if h, err := callerauth.Sign(tt.key, r); err == nil {
				t.Errorf("Sign = %+v, nil; want an error", h)
			}
		})
	}
}

// TestSign_MessageLayout pins the signed bytes: seven length-prefixed fields after the domain tag.
func TestSign_MessageLayout(t *testing.T) {
	pub, priv := newKey(t)
	h := mustSign(priv, sampleRequest())

	sig, err := base64.RawURLEncoding.DecodeString(h.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("signature %q: %d bytes, err %v", h.Signature, len(sig), err)
	}
	key, err := base64.RawURLEncoding.DecodeString(h.PublicKey)
	if err != nil || !bytes.Equal(key, pub) {
		t.Fatalf("public key %q does not encode the signer's key (err %v)", h.PublicKey, err)
	}
	sum := sha256.Sum256([]byte("x"))
	msg := frame(
		[]byte("machina-request-v1"), []byte("aud"), []byte("POST"), []byte("/p.v1.S/M"),
		sum[:], []byte("1700000000"), []byte("n1"),
	)
	if !ed25519.Verify(pub, msg, sig) {
		t.Error("signature does not verify over the documented message")
	}
	if h.Audience != "aud" || h.Expiry != "1700000000" || h.Nonce != "n1" {
		t.Errorf("headers = %+v, want audience aud, expiry 1700000000, nonce n1", h)
	}
}

// TestSign_Deterministic pins that the same key and request sign to the same headers, so Sign adds no randomness.
func TestSign_Deterministic(t *testing.T) {
	_, priv := newKey(t)
	if a, b := mustSign(priv, sampleRequest()), mustSign(priv, sampleRequest()); a != b {
		t.Errorf("Sign differs between calls: %+v vs %+v", a, b)
	}
}

// TestHeaders_Set pins that Set writes the five headers once each, replaces earlier values and leaves other headers alone.
func TestHeaders_Set(t *testing.T) {
	_, priv := newKey(t)
	h := mustSign(priv, sampleRequest())
	hdr := http.Header{}
	hdr.Set("Catalyst-Principal", "mallory")
	hdr.Add("Machina-Nonce", "stale")
	h.Set(hdr)
	h.Set(hdr)

	want := map[string]string{
		"Machina-Public-Key": h.PublicKey,
		"Machina-Audience":   h.Audience,
		"Machina-Expiry":     h.Expiry,
		"Machina-Nonce":      h.Nonce,
		"Machina-Signature":  h.Signature,
	}
	for name, value := range want {
		if got := hdr.Values(name); len(got) != 1 || got[0] != value {
			t.Errorf("%s = %q, want exactly [%q]", name, got, value)
		}
	}
	if got := hdr.Get("Catalyst-Principal"); got != "mallory" {
		t.Errorf("Set touched Catalyst-Principal: %q", got)
	}
}

// TestHeaders_Token pins the console token: the five values joined by single spaces, key first, signature last.
func TestHeaders_Token(t *testing.T) {
	_, priv := newKey(t)
	h := mustSign(priv, sampleRequest())
	want := strings.Join([]string{h.PublicKey, h.Audience, h.Expiry, h.Nonce, h.Signature}, " ")
	if got := h.Token(); got != want {
		t.Errorf("Token() = %q, want %q", got, want)
	}
}

// TestAccountOf pins the chain's address rule: lowercase hex of the first 20 bytes of sha256 of the key.
func TestAccountOf(t *testing.T) {
	pub, _ := newKey(t)
	sum := sha256.Sum256(pub)
	want := callerauth.Account(hex.EncodeToString(sum[:20]))
	got := callerauth.AccountOf(pub)
	if got != want || len(got) != 40 {
		t.Errorf("AccountOf = %q, want %q", got, want)
	}
}

// TestNewNonce pins the nonce form: 16 random bytes in unpadded base64url, fresh on every call.
func TestNewNonce(t *testing.T) {
	a, b := callerauth.NewNonce(), callerauth.NewNonce()
	if a == b {
		t.Fatalf("two nonces are both %q", a)
	}
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(raw) != 16 || len(a) != 22 {
		t.Errorf("nonce %q: %d bytes, err %v", a, len(raw), err)
	}
}
