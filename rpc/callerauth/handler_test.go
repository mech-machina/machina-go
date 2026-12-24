package callerauth_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/callerauth"
)

const (
	rpcPath = "/catalyst.run.v1.RunService/InvokeRun"
	// principalHeader is the header the wrapped service reads its caller from.
	principalHeader = "X-Principal"
)

// downstream records what the handler behind the middleware saw.
type downstream struct {
	calls     int
	principal []string
	body      []byte
}

func (d *downstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.calls++
	d.principal = r.Header.Values(principalHeader)
	d.body, _ = io.ReadAll(r.Body)
	w.WriteHeader(http.StatusOK)
}

func setup(t *testing.T) (http.Handler, *downstream) {
	t.Helper()
	next := &downstream{}
	return newAuth(t, "aud").Handler("catalyst.run.v1", principalHeader, next), next
}

func handlerFor(t *testing.T, domain string) http.Handler {
	t.Helper()
	return newAuth(t, "aud").Handler(domain, principalHeader, &downstream{})
}

func signedPOST(t *testing.T, priv ed25519.PrivateKey, audience, path string, body []byte, expiry time.Time) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	mustSign(priv, callerauth.Request{
		Audience: audience, Method: req.Method, Path: req.URL.EscapedPath(), Body: body,
		Expiry: expiry, Nonce: callerauth.NewNonce(),
	}).Set(req.Header)
	return req
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type errorDetail struct {
	Type  string `json:"type"`
	Debug struct {
		Reason   string            `json:"reason"`
		Domain   string            `json:"domain"`
		Metadata map[string]string `json:"metadata"`
	} `json:"debug"`
}

type connectError struct {
	Code    string        `json:"code"`
	Message string        `json:"message"`
	Details []errorDetail `json:"details"`
}

// wantUnauthenticated checks a Connect unary refusal and returns its request ID.
func wantUnauthenticated(t *testing.T, rec *httptest.ResponseRecorder, domain string) string {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body %s", rec.Code, rec.Body)
	}
	var e connectError
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	return checkError(t, e, domain)
}

func checkError(t *testing.T, e connectError, domain string) string {
	t.Helper()
	if e.Code != "unauthenticated" || e.Message != "unauthenticated" || len(e.Details) != 1 {
		t.Fatalf("error = %+v, want code and message unauthenticated with one detail", e)
	}
	d := e.Details[0]
	if d.Type != "google.rpc.ErrorInfo" || d.Debug.Reason != "UNAUTHENTICATED" || d.Debug.Domain != domain {
		t.Errorf("detail = %+v, want ErrorInfo UNAUTHENTICATED in domain %q", d, domain)
	}
	if d.Debug.Metadata["request_id"] == "" {
		t.Error("detail has no request_id")
	}
	return d.Debug.Metadata["request_id"]
}

// TestHandler_SignedRequestActsAsAccount pins R2: the one principal header is the derived account, whatever the caller sent, and the body is intact.
func TestHandler_SignedRequestActsAsAccount(t *testing.T) {
	pub, priv := newKey(t)
	h, next := setup(t)
	body := []byte(`{"x":1}`)
	req := signedPOST(t, priv, "aud", rpcPath, body, time.Now().Add(30*time.Second))
	req.Header.Set(principalHeader, "mallory")
	req.Header.Add(principalHeader, "alice")

	if rec := serve(h, req); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body)
	}
	want := []string{string(callerauth.AccountOf(pub))}
	if next.calls != 1 || len(next.principal) != 1 || next.principal[0] != want[0] {
		t.Errorf("downstream calls=%d principal=%q, want 1 call as %q", next.calls, next.principal, want)
	}
	if !bytes.Equal(next.body, body) {
		t.Errorf("downstream body = %q, want %q", next.body, body)
	}
}

// TestHandler_UsesTheGivenPrincipalHeader pins that the header the middleware strips and sets is the one Handler is given.
func TestHandler_UsesTheGivenPrincipalHeader(t *testing.T) {
	pub, priv := newKey(t)
	var seen []string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Header.Values("X-Account")
	})
	h := newAuth(t, "aud").Handler("catalyst.run.v1", "X-Account", next)
	req := signedPOST(t, priv, "aud", rpcPath, []byte(`{}`), time.Now().Add(30*time.Second))
	req.Header.Set("X-Account", "mallory")
	serve(h, req)
	if len(seen) != 1 || seen[0] != string(callerauth.AccountOf(pub)) {
		t.Errorf("X-Account = %q, want only %q", seen, callerauth.AccountOf(pub))
	}
}

// TestHandler_PrincipalOnlyIsRefused pins R1: a request that names an account and carries no signature never reaches the service.
func TestHandler_PrincipalOnlyIsRefused(t *testing.T) {
	h, next := setup(t)
	req := httptest.NewRequest(http.MethodPost, rpcPath, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(principalHeader, "alice")
	wantUnauthenticated(t, serve(h, req), "catalyst.run.v1")
	if next.calls != 0 {
		t.Errorf("downstream called %d times", next.calls)
	}
}

// TestHandler_RefusesTampering pins R3: any change to what was signed, or a malformed header, is 401 with the same body shape and no downstream call.
func TestHandler_RefusesTampering(t *testing.T) {
	_, other := newKey(t)
	otherPub := other.Public().(ed25519.PublicKey)
	now := time.Now()
	body := []byte(`{"x":1}`)
	signed := func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
		return signedPOST(t, priv, "aud", rpcPath, body, now.Add(30*time.Second))
	}
	cases := map[string]func(t *testing.T, priv ed25519.PrivateKey) *http.Request{
		"method": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Method = http.MethodPut
			return r
		},
		"path": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.URL.Path = "/catalyst.run.v1.RunService/CancelRun"
			return r
		},
		"body": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Body = io.NopCloser(strings.NewReader(`{"x":2}`))
			return r
		},
		"audience header": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Set("Machina-Audience", "other")
			return r
		},
		"signed for another audience": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			return signedPOST(t, priv, "other", rpcPath, body, now.Add(30*time.Second))
		},
		"expiry header": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Set("Machina-Expiry", "4102444800")
			return r
		},
		"expired": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			return signedPOST(t, priv, "aud", rpcPath, body, now.Add(-5*time.Second))
		},
		"too far ahead": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			return signedPOST(t, priv, "aud", rpcPath, body, now.Add(70*time.Second))
		},
		"nonce header": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Set("Machina-Nonce", "AAAAAAAAAAAAAAAAAAAAAA")
			return r
		},
		"another key": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Set("Machina-Public-Key", b64(otherPub))
			return r
		},
		"malformed signature": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Set("Machina-Signature", "not-base64!")
			return r
		},
		"repeated nonce": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Add("Machina-Nonce", r.Header.Get("Machina-Nonce"))
			return r
		},
		"missing public key": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Del("Machina-Public-Key")
			return r
		},
		"missing audience": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Del("Machina-Audience")
			return r
		},
		"missing expiry": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Del("Machina-Expiry")
			return r
		},
		"missing nonce": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Del("Machina-Nonce")
			return r
		},
		"missing signature": func(t *testing.T, priv ed25519.PrivateKey) *http.Request {
			r := signed(t, priv)
			r.Header.Del("Machina-Signature")
			return r
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			_, priv := newKey(t)
			h, next := setup(t)
			wantUnauthenticated(t, serve(h, build(t, priv)), "catalyst.run.v1")
			if next.calls != 0 {
				t.Errorf("downstream called %d times", next.calls)
			}
		})
	}
}

// TestHandler_RefusesReplay pins R3: the same signed request is accepted once and refused after.
func TestHandler_RefusesReplay(t *testing.T) {
	_, priv := newKey(t)
	h, next := setup(t)
	first := signedPOST(t, priv, "aud", rpcPath, []byte(`{}`), time.Now().Add(30*time.Second))
	again := httptest.NewRequest(http.MethodPost, rpcPath, strings.NewReader(`{}`))
	again.Header = first.Header.Clone()

	if rec := serve(h, first); rec.Code != http.StatusOK {
		t.Fatalf("first status = %d", rec.Code)
	}
	wantUnauthenticated(t, serve(h, again), "catalyst.run.v1")
	if next.calls != 1 {
		t.Errorf("downstream called %d times, want 1", next.calls)
	}
}

// TestHandler_BodyLimit pins R4: a body over 1 MiB is 413 before any signature work, known length or not; exactly 1 MiB passes.
func TestHandler_BodyLimit(t *testing.T) {
	_, priv := newKey(t)
	big := bytes.Repeat([]byte("a"), 1<<20+1)

	for name, unknownLength := range map[string]bool{"declared length": false, "unknown length": true} {
		t.Run(name, func(t *testing.T) {
			h, next := setup(t)
			req := httptest.NewRequest(http.MethodPost, rpcPath, bytes.NewReader(big))
			if unknownLength {
				req.ContentLength = -1
			}
			rec := serve(h, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want 413", rec.Code)
			}
			var e struct{ Code, Message string }
			if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != "resource_exhausted" || e.Message != "request body too large" {
				t.Errorf("body = %q (%v), want resource_exhausted / request body too large", rec.Body, err)
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
				t.Errorf("Content-Type = %q", got)
			}
			if next.calls != 0 {
				t.Errorf("downstream called %d times", next.calls)
			}
		})
	}

	t.Run("exactly the limit", func(t *testing.T) {
		h, next := setup(t)
		exact := big[:1<<20]
		if rec := serve(h, signedPOST(t, priv, "aud", rpcPath, exact, time.Now().Add(30*time.Second))); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if !bytes.Equal(next.body, exact) {
			t.Errorf("downstream saw %d bytes, want %d", len(next.body), len(exact))
		}
	})
}

// TestHandler_ErrorInTheRequestsProtocol pins WERR-1 and WERR-2: the refusal is the same code, message and ErrorInfo in each wire protocol, with the domain of the service called.
func TestHandler_ErrorInTheRequestsProtocol(t *testing.T) {
	domains := map[string]string{
		"/catalyst.run.v1.RunService/InvokeRun":         "catalyst.run.v1",
		"/catalyst.control.v1.ControlService/KillRun":   "catalyst.control.v1",
		"/catalyst.trigger.v1.TriggerService/ListTrigs": "catalyst.trigger.v1",
	}
	unsigned := func(path, contentType string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Content-Type", contentType)
		return req
	}

	t.Run("connect unary", func(t *testing.T) {
		for path, domain := range domains {
			rec := serve(handlerFor(t, domain), unsigned(path, "application/json"))
			wantUnauthenticated(t, rec, domain)
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
				t.Errorf("%s: Content-Type = %q", path, got)
			}
		}
	})

	t.Run("connect streaming", func(t *testing.T) {
		for path, domain := range domains {
			rec := serve(handlerFor(t, domain), unsigned(path, "application/connect+json"))
			body := rec.Body.Bytes()
			if rec.Code != http.StatusOK || len(body) < 5 || body[0]&2 == 0 {
				t.Fatalf("%s: status %d, body %q; want 200 and an end-of-stream frame", path, rec.Code, body)
			}
			if n := binary.BigEndian.Uint32(body[1:5]); int(n) != len(body)-5 {
				t.Fatalf("%s: frame length %d, payload %d", path, n, len(body)-5)
			}
			var end struct {
				Error connectError `json:"error"`
			}
			if err := json.Unmarshal(body[5:], &end); err != nil {
				t.Fatalf("%s: end frame %q: %v", path, body[5:], err)
			}
			checkError(t, end.Error, domain)
		}
	})

	t.Run("grpc and grpc-web", func(t *testing.T) {
		h, _ := setup(t)
		for _, contentType := range []string{"application/grpc", "application/grpc+proto", "application/grpc-web", "application/grpc-web+proto"} {
			rec := serve(h, unsigned("/catalyst.run.v1.RunService/InvokeRun", contentType))
			if rec.Code != http.StatusOK || rec.Header().Get("Grpc-Status") != "16" || rec.Header().Get("Grpc-Message") != "unauthenticated" {
				t.Errorf("%s: status %d, grpc-status %q, grpc-message %q; want 200, 16, unauthenticated",
					contentType, rec.Code, rec.Header().Get("Grpc-Status"), rec.Header().Get("Grpc-Message"))
			}
			if rec.Header().Get("Grpc-Status-Details-Bin") == "" {
				t.Errorf("%s: no grpc-status-details-bin", contentType)
			}
		}
	})

	t.Run("request ids differ", func(t *testing.T) {
		h, _ := setup(t)
		a := wantUnauthenticated(t, serve(h, unsigned(rpcPath, "application/json")), "catalyst.run.v1")
		b := wantUnauthenticated(t, serve(h, unsigned(rpcPath, "application/json")), "catalyst.run.v1")
		if a == b {
			t.Errorf("two refusals share request_id %q", a)
		}
	})
}

// TestHandler_LogsCauseNotSecrets pins WERR-4: a refusal logs the path and the derived account, and never the key, nonce or signature.
func TestHandler_LogsCauseNotSecrets(t *testing.T) {
	pub, priv := newKey(t)
	var logs bytes.Buffer
	a, err := callerauth.New("aud", slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	req := signedPOST(t, priv, "other", rpcPath, []byte(`{}`), time.Now().Add(30*time.Second))
	secrets := []string{
		req.Header.Get("Machina-Public-Key"), req.Header.Get("Machina-Nonce"), req.Header.Get("Machina-Signature"),
	}
	serve(a.Handler("catalyst.run.v1", principalHeader, &downstream{}), req)

	out := logs.String()
	for _, want := range []string{rpcPath, string(callerauth.AccountOf(pub))} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Errorf("log holds %q: %s", secret, out)
		}
	}
}
