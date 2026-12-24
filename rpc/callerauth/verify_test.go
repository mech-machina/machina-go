package callerauth_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/callerauth"
)

const signInPath = "/console/sign-in"

func newAuth(t *testing.T, audience string) *callerauth.Authenticator {
	t.Helper()
	a, err := callerauth.New(audience, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// signIn signs the console sign-in request: POST, the sign-in path, an empty body.
func signIn(priv ed25519.PrivateKey, audience string, expiry time.Time, nonce string) callerauth.Headers {
	return mustSign(priv, callerauth.Request{
		Audience: audience, Method: http.MethodPost, Path: signInPath, Expiry: expiry, Nonce: nonce,
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// TestVerifyToken_Accepts pins that a token inside the window yields the account derived from its key.
func TestVerifyToken_Accepts(t *testing.T) {
	pub, priv := newKey(t)
	a := newAuth(t, "aud")
	for name, expiry := range map[string]time.Time{
		"soon":      time.Now().Add(2 * time.Second),
		"near edge": time.Now().Add(50 * time.Second),
	} {
		got, err := a.VerifyToken(t.Context(), signIn(priv, "aud", expiry, callerauth.NewNonce()).Token(), signInPath)
		if err != nil || got != callerauth.AccountOf(pub) {
			t.Errorf("%s: VerifyToken = %q, %v; want %q", name, got, err, callerauth.AccountOf(pub))
		}
	}
}

// TestVerifyToken_Refuses pins every check of R3 and the header parsing, each as an error and no account.
func TestVerifyToken_Refuses(t *testing.T) {
	otherPub, _ := newKey(t)
	now := time.Now()
	valid := func(priv ed25519.PrivateKey) callerauth.Headers {
		return signIn(priv, "aud", now.Add(30*time.Second), callerauth.NewNonce())
	}
	cases := map[string]func(priv ed25519.PrivateKey) (token, path string){
		"wrong audience": func(priv ed25519.PrivateKey) (string, string) {
			return signIn(priv, "other", now.Add(30*time.Second), callerauth.NewNonce()).Token(), signInPath
		},
		"expired": func(priv ed25519.PrivateKey) (string, string) {
			return signIn(priv, "aud", now.Add(-5*time.Second), callerauth.NewNonce()).Token(), signInPath
		},
		"too far ahead": func(priv ed25519.PrivateKey) (string, string) {
			return signIn(priv, "aud", now.Add(70*time.Second), callerauth.NewNonce()).Token(), signInPath
		},
		"verified at another path": func(priv ed25519.PrivateKey) (string, string) {
			return valid(priv).Token(), "/console/other"
		},
		"signed for another method": func(priv ed25519.PrivateKey) (string, string) {
			h := mustSign(priv, callerauth.Request{
				Audience: "aud", Method: http.MethodGet, Path: signInPath,
				Expiry: now.Add(30 * time.Second), Nonce: callerauth.NewNonce(),
			})
			return h.Token(), signInPath
		},
		"signed over a body": func(priv ed25519.PrivateKey) (string, string) {
			h := mustSign(priv, callerauth.Request{
				Audience: "aud", Method: http.MethodPost, Path: signInPath, Body: []byte("x"),
				Expiry: now.Add(30 * time.Second), Nonce: callerauth.NewNonce(),
			})
			return h.Token(), signInPath
		},
		"another key's signature": func(priv ed25519.PrivateKey) (string, string) {
			h := valid(priv)
			h.PublicKey = b64(otherPub)
			return h.Token(), signInPath
		},
		"changed expiry": func(priv ed25519.PrivateKey) (string, string) {
			h := valid(priv)
			h.Expiry = "+" + h.Expiry
			return h.Token(), signInPath
		},
		"four fields": func(priv ed25519.PrivateKey) (string, string) {
			return strings.Join(strings.Fields(valid(priv).Token())[:4], " "), signInPath
		},
		"trailing space": func(priv ed25519.PrivateKey) (string, string) {
			return valid(priv).Token() + " ", signInPath
		},
		"empty": func(ed25519.PrivateKey) (string, string) { return "", signInPath },
		"key not base64url": func(priv ed25519.PrivateKey) (string, string) {
			h := valid(priv)
			h.PublicKey = "!!!"
			return h.Token(), signInPath
		},
		"short key": func(priv ed25519.PrivateKey) (string, string) {
			h := valid(priv)
			h.PublicKey = b64(make([]byte, 31))
			return h.Token(), signInPath
		},
		"nonce too long": func(priv ed25519.PrivateKey) (string, string) {
			h := valid(priv)
			h.Nonce = strings.Repeat("a", 65)
			return h.Token(), signInPath
		},
		"nonce outside the alphabet": func(priv ed25519.PrivateKey) (string, string) {
			h := valid(priv)
			h.Nonce = "a+b"
			return h.Token(), signInPath
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			_, priv := newKey(t)
			token, path := build(priv)
			if got, err := newAuth(t, "aud").VerifyToken(t.Context(), token, path); err == nil || got != "" {
				t.Errorf("VerifyToken = %q, %v; want an error and no account", got, err)
			}
		})
	}
}

// TestVerifyToken_Replay pins that a token signs in once and that a fresh nonce is a fresh request.
func TestVerifyToken_Replay(t *testing.T) {
	_, priv := newKey(t)
	a := newAuth(t, "aud")
	token := signIn(priv, "aud", time.Now().Add(30*time.Second), "nonce-1").Token()
	if _, err := a.VerifyToken(t.Context(), token, signInPath); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := a.VerifyToken(t.Context(), token, signInPath); err == nil {
		t.Error("second use of the same token accepted")
	}
	if _, err := a.VerifyToken(t.Context(), signIn(priv, "aud", time.Now().Add(30*time.Second), "nonce-2").Token(), signInPath); err != nil {
		t.Errorf("fresh nonce refused: %v", err)
	}
}

// TestVerifyToken_NonceIsPerKey pins that a nonce is used up per (key, nonce) pair, not globally.
func TestVerifyToken_NonceIsPerKey(t *testing.T) {
	a := newAuth(t, "aud")
	for range 2 {
		_, priv := newKey(t)
		if _, err := a.VerifyToken(t.Context(), signIn(priv, "aud", time.Now().Add(30*time.Second), "shared").Token(), signInPath); err != nil {
			t.Errorf("same nonce from another key refused: %v", err)
		}
	}
}

// TestVerifyToken_ForgedSignatureKeepsNonce pins that a nonce is recorded only after its signature verifies.
func TestVerifyToken_ForgedSignatureKeepsNonce(t *testing.T) {
	pub, priv := newKey(t)
	a := newAuth(t, "aud")
	genuine := signIn(priv, "aud", time.Now().Add(30*time.Second), "victim-nonce")
	forged := genuine
	forged.Signature = b64(make([]byte, ed25519.SignatureSize))
	if _, err := a.VerifyToken(t.Context(), forged.Token(), signInPath); err == nil {
		t.Fatal("forged signature accepted")
	}
	if got, err := a.VerifyToken(t.Context(), genuine.Token(), signInPath); err != nil || got != callerauth.AccountOf(pub) {
		t.Errorf("genuine token after a forgery = %q, %v", got, err)
	}
}

// TestVerifyToken_ConcurrentReplay pins that check-and-record is atomic: of many racing uses of one token, one wins.
func TestVerifyToken_ConcurrentReplay(t *testing.T) {
	_, priv := newKey(t)
	a := newAuth(t, "aud")
	token := signIn(priv, "aud", time.Now().Add(30*time.Second), "race").Token()
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.VerifyToken(t.Context(), token, signInPath); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Errorf("%d concurrent uses accepted, want 1", got)
	}
}

// TestNew_Validation pins the audience form (1-256 visible ASCII) and the required logger.
func TestNew_Validation(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cases := map[string]struct {
		audience string
		logger   *slog.Logger
		isValid  bool
	}{
		"plain":        {"catalyst.example", logger, true},
		"longest":      {strings.Repeat("a", 256), logger, true},
		"empty":        {"", logger, false},
		"too long":     {strings.Repeat("a", 257), logger, false},
		"space":        {"a b", logger, false},
		"non ascii":    {"café", logger, false},
		"control char": {"a\tb", logger, false},
		"nil logger":   {"aud", nil, false},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			a, err := callerauth.New(tt.audience, tt.logger)
			if (err == nil) != tt.isValid || (err == nil) != (a != nil) {
				t.Errorf("New(%q) = %v, %v; want valid=%v", tt.audience, a, err, tt.isValid)
			}
		})
	}
}
