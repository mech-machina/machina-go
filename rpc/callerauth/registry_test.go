package callerauth_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/callerauth"
)

var errRegistryDown = errors.New("ledger down")

const accountHeader = "X-Account"

// accountSink records the principals the handler behind the middleware saw.
type accountSink struct {
	calls     int
	principal []string
}

func (s *accountSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls++
	s.principal = r.Header.Values(accountHeader)
	w.WriteHeader(http.StatusOK)
}

// keyRegistry is an in-memory Registry that records the accounts it was asked for.
type keyRegistry struct {
	keys  map[callerauth.Account][]ed25519.PublicKey
	err   error
	reads []callerauth.Account
}

func (r *keyRegistry) DeviceKeys(_ context.Context, account callerauth.Account) ([]ed25519.PublicKey, error) {
	r.reads = append(r.reads, account)
	if r.err != nil {
		return nil, r.err
	}
	return r.keys[account], nil
}

func registryAuth(t *testing.T, logs io.Writer, opts ...callerauth.Option) *callerauth.Authenticator {
	t.Helper()
	a, err := callerauth.New("aud", slog.New(slog.NewTextHandler(logs, nil)), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func registryHandler(t *testing.T, reg callerauth.Registry) (http.Handler, *accountSink) {
	t.Helper()
	next := &accountSink{}
	a := registryAuth(t, io.Discard, callerauth.WithRegistry(reg))
	return a.Handler("catalyst.run.v1", accountHeader, next), next
}

// namedPOST is a signed InvokeRun request naming account; an empty account names none.
func namedPOST(t *testing.T, priv ed25519.PrivateKey, account callerauth.Account) *http.Request {
	t.Helper()
	body := []byte(`{}`)
	req := signedPOST(t, priv, "aud", rpcPath, body, time.Now().Add(30*time.Second))
	mustSign(priv, callerauth.Request{
		Audience: "aud", Method: req.Method, Path: req.URL.EscapedPath(), Body: body,
		Expiry: time.Now().Add(30 * time.Second), Nonce: callerauth.NewNonce(), Account: account,
	}).Set(req.Header)
	return req
}

// TestHandler_Registry pins R7: a request is accepted only if its signer is on the account it acts as, read anew each time.
func TestHandler_Registry(t *testing.T) {
	ownPub, own := newKey(t)
	devicePub, device := newKey(t)
	_, stranger := newKey(t)
	account := callerauth.AccountOf(ownPub)
	reg := &keyRegistry{keys: map[callerauth.Account][]ed25519.PublicKey{account: {ownPub, devicePub}}}
	h, next := registryHandler(t, reg)

	accepted := map[string]*http.Request{
		"own key, no account named":        namedPOST(t, own, ""),
		"own key naming its account":       namedPOST(t, own, account),
		"second device naming the account": namedPOST(t, device, account),
	}
	for name, req := range accepted {
		rec := serve(h, req)
		if rec.Code != http.StatusOK || len(next.principal) != 1 || next.principal[0] != string(account) {
			t.Errorf("%s: status %d, principal %q; want 200 as %q", name, rec.Code, next.principal, account)
		}
		if got := reg.reads[len(reg.reads)-1]; got != account {
			t.Errorf("%s: registry asked for %q, want %q", name, got, account)
		}
	}

	calls := next.calls
	refused := map[string]*http.Request{
		"second device naming no account": namedPOST(t, device, ""),
		"stranger naming the account":     namedPOST(t, stranger, account),
		"unknown account":                 namedPOST(t, own, namedAccount),
	}
	for name, req := range refused {
		t.Run(name, func(t *testing.T) {
			wantUnauthenticated(t, serve(h, req), "catalyst.run.v1")
		})
	}
	reg.keys[account] = []ed25519.PublicKey{devicePub}
	wantUnauthenticated(t, serve(h, namedPOST(t, own, account)), "catalyst.run.v1")
	if next.calls != calls {
		t.Errorf("downstream reached by %d refused requests", next.calls-calls)
	}
}

// TestHandler_AccountHeader pins that a malformed or altered account header is refused without a registry read.
func TestHandler_AccountHeader(t *testing.T) {
	ownPub, own := newKey(t)
	account := callerauth.AccountOf(ownPub)
	altered := func(named callerauth.Account, alter func(http.Header)) *http.Request {
		req := namedPOST(t, own, named)
		alter(req.Header)
		return req
	}
	set := func(value string) func(http.Header) {
		return func(h http.Header) { h.Set("Machina-Account", value) }
	}
	cases := map[string]*http.Request{
		"added after signing":   altered("", set(string(account))),
		"removed after signing": altered(account, func(h http.Header) { h.Del("Machina-Account") }),
		"changed after signing": altered(account, set(string(namedAccount))),
		"empty":                 altered("", set("")),
		"short":                 altered(account, set(string(account[:39]))),
		"not hex":               altered(account, set(strings.Repeat("g", 40))),
		"twice":                 altered(account, func(h http.Header) { h.Add("Machina-Account", string(account)) }),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			reg := &keyRegistry{keys: map[callerauth.Account][]ed25519.PublicKey{account: {ownPub}}}
			h, next := registryHandler(t, reg)
			wantUnauthenticated(t, serve(h, req), "catalyst.run.v1")
			if next.calls != 0 || len(reg.reads) != 0 {
				t.Errorf("downstream calls %d, registry reads %q; want neither", next.calls, reg.reads)
			}
		})
	}
}

// TestHandler_AccountWithoutRegistry pins that without a registry a named account is refused and other requests pass.
func TestHandler_AccountWithoutRegistry(t *testing.T) {
	pub, priv := newKey(t)
	for name, opts := range map[string][]callerauth.Option{
		"no option":    nil,
		"nil registry": {callerauth.WithRegistry(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			next := &accountSink{}
			h := registryAuth(t, io.Discard, opts...).Handler("catalyst.run.v1", accountHeader, next)
			wantUnauthenticated(t, serve(h, namedPOST(t, priv, callerauth.AccountOf(pub))), "catalyst.run.v1")
			if rec := serve(h, namedPOST(t, priv, "")); rec.Code != http.StatusOK || next.calls != 1 {
				t.Errorf("unnamed request: status %d, downstream calls %d; want 200 and 1", rec.Code, next.calls)
			}
		})
	}
}

func checkUnavailable(t *testing.T, payload []byte) string {
	t.Helper()
	var e connectError
	if err := json.Unmarshal(payload, &e); err != nil {
		t.Fatalf("body %q: %v", payload, err)
	}
	if e.Code != "unavailable" || e.Message != "unavailable" || len(e.Details) != 1 {
		t.Fatalf("error = %+v, want code and message unavailable with one detail", e)
	}
	d := e.Details[0].Debug
	if d.Reason != "REGISTRY_UNAVAILABLE" || d.Domain != "catalyst.run.v1" || d.Metadata["request_id"] == "" {
		t.Errorf("detail = %+v, want REGISTRY_UNAVAILABLE in catalyst.run.v1 with a request_id", d)
	}
	return d.Metadata["request_id"]
}

// TestHandler_RegistryUnavailable pins that an unreadable registry is UNAVAILABLE in each protocol and leaves the signature usable.
func TestHandler_RegistryUnavailable(t *testing.T) {
	pub, priv := newKey(t)
	account := callerauth.AccountOf(pub)
	for name, contentType := range map[string]string{
		"connect unary":     "application/json",
		"connect streaming": "application/connect+json",
		"grpc":              "application/grpc",
	} {
		t.Run(name, func(t *testing.T) {
			reg := &keyRegistry{keys: map[callerauth.Account][]ed25519.PublicKey{account: {pub}}, err: errRegistryDown}
			h, next := registryHandler(t, reg)
			req := namedPOST(t, priv, "")
			req.Header.Set("Content-Type", contentType)
			rec := serve(h, req)
			switch name {
			case "connect unary":
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503", rec.Code)
				}
				checkUnavailable(t, rec.Body.Bytes())
			case "connect streaming":
				body := rec.Body.Bytes()
				if rec.Code != http.StatusOK || len(body) < 5 || body[0]&2 == 0 ||
					int(binary.BigEndian.Uint32(body[1:5])) != len(body)-5 {
					t.Fatalf("status %d, body %q; want 200 and an end-of-stream frame", rec.Code, body)
				}
				var end struct {
					Error json.RawMessage `json:"error"`
				}
				if err := json.Unmarshal(body[5:], &end); err != nil {
					t.Fatal(err)
				}
				checkUnavailable(t, end.Error)
			default:
				if rec.Header().Get("Grpc-Status") != "14" || rec.Header().Get("Grpc-Message") != "unavailable" ||
					rec.Header().Get("Grpc-Status-Details-Bin") == "" {
					t.Errorf("headers = %v, want grpc-status 14, message unavailable and details", rec.Header())
				}
			}
			if next.calls != 0 {
				t.Errorf("downstream called %d times", next.calls)
			}

			reg.err = nil
			req.Body = io.NopCloser(strings.NewReader(`{}`))
			if rec := serve(h, req); rec.Code != http.StatusOK || next.calls != 1 {
				t.Errorf("after recovery: status %d, downstream calls %d; want 200 and 1", rec.Code, next.calls)
			}
		})
	}
}

// TestVerifyToken_Registry pins that console sign-in is checked against the registry and tells an outage from a refusal.
func TestVerifyToken_Registry(t *testing.T) {
	pub, priv := newKey(t)
	_, stranger := newKey(t)
	account := callerauth.AccountOf(pub)
	reg := &keyRegistry{keys: map[callerauth.Account][]ed25519.PublicKey{account: {pub}}}
	a := registryAuth(t, io.Discard, callerauth.WithRegistry(reg))
	token := func(key ed25519.PrivateKey) string {
		return signIn(key, "aud", time.Now().Add(30*time.Second), callerauth.NewNonce()).Token()
	}

	if got, err := a.VerifyToken(t.Context(), token(priv), signInPath); err != nil || got != account {
		t.Errorf("registered key: VerifyToken = %q, %v; want %q", got, err, account)
	}
	if got, err := a.VerifyToken(t.Context(), token(stranger), signInPath); got != "" ||
		!errors.Is(err, callerauth.ErrUnauthenticated) {
		t.Errorf("unregistered key: VerifyToken = %q, %v; want ErrUnauthenticated", got, err)
	}

	reg.err = errRegistryDown
	held := token(priv)
	got, err := a.VerifyToken(t.Context(), held, signInPath)
	if got != "" || !errors.Is(err, callerauth.ErrUnavailable) || !errors.Is(err, errRegistryDown) ||
		errors.Is(err, callerauth.ErrUnauthenticated) {
		t.Errorf("unreadable registry: VerifyToken = %q, %v; want ErrUnavailable only", got, err)
	}
	reg.err = nil
	if got, err := a.VerifyToken(t.Context(), held, signInPath); err != nil || got != account {
		t.Errorf("after recovery: VerifyToken = %q, %v; want %q", got, err, account)
	}
}

// TestHandler_LogsRegistryFailure pins that a registry failure is logged with account and request id, and the cause stays out of the response.
func TestHandler_LogsRegistryFailure(t *testing.T) {
	pub, priv := newKey(t)
	var logs bytes.Buffer
	reg := &keyRegistry{err: errRegistryDown}
	h := registryAuth(t, &logs, callerauth.WithRegistry(reg)).
		Handler("catalyst.run.v1", accountHeader, &accountSink{})
	req := namedPOST(t, priv, "")
	secrets := []string{
		req.Header.Get("Machina-Public-Key"), req.Header.Get("Machina-Nonce"), req.Header.Get("Machina-Signature"),
	}
	rec := serve(h, req)
	requestID := checkUnavailable(t, rec.Body.Bytes())

	out := logs.String()
	for _, want := range []string{"level=ERROR", rpcPath, string(callerauth.AccountOf(pub)), requestID, "ledger down"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Errorf("log holds %q: %s", secret, out)
		}
	}
	if strings.Contains(rec.Body.String(), "ledger down") {
		t.Errorf("response leaks the cause: %s", rec.Body)
	}
}
