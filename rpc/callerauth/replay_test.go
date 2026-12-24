package callerauth_test

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/callerauth"
)

// stallRegistry lets every key sign for its account, and holds reads of one account while stalled is set.
type stallRegistry struct {
	keys    map[callerauth.Account][]ed25519.PublicKey
	account callerauth.Account
	stalled chan struct{}
	entered chan struct{}
}

func (r *stallRegistry) DeviceKeys(_ context.Context, account callerauth.Account) ([]ed25519.PublicKey, error) {
	if r.stalled != nil && account == r.account {
		close(r.entered)
		<-r.stalled
	}
	return r.keys[account], nil
}

// TestHandler_ReplayAcrossSlowRegistry pins that a replay held in a registry read past its expiry is
// refused, even after another accepted request has swept the first one's nonce.
func TestHandler_ReplayAcrossSlowRegistry(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, other := newKey(t)
	account := callerauth.AccountOf(pub)
	reg := &stallRegistry{account: account, keys: map[callerauth.Account][]ed25519.PublicKey{
		account: {pub}, callerauth.AccountOf(otherPub): {otherPub},
	}}
	next := &accountSink{}
	h := registryAuth(t, io.Discard, callerauth.WithRegistry(reg)).Handler("catalyst.run.v1", accountHeader, next)
	serve := func(req *http.Request) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}

	expiry := time.Now().Add(2 * time.Second)
	nonce := callerauth.NewNonce()
	request := func() *http.Request {
		return signedPOSTNonce(t, priv, expiry, nonce)
	}
	if code := serve(request()); code != http.StatusOK {
		t.Fatalf("first request: status %d", code)
	}

	reg.stalled, reg.entered = make(chan struct{}), make(chan struct{})
	replayed := make(chan int, 1)
	replay := request()
	go func() { replayed <- serve(replay) }()
	<-reg.entered
	time.Sleep(time.Until(time.Unix(expiry.Unix()+1, 0)) + 100*time.Millisecond)
	if code := serve(namedPOST(t, other, "")); code != http.StatusOK {
		t.Fatalf("other request: status %d", code)
	}
	close(reg.stalled)

	if code := <-replayed; code != http.StatusUnauthorized {
		t.Errorf("replay: status %d, want %d", code, http.StatusUnauthorized)
	}
	if next.calls != 2 {
		t.Errorf("handler ran %d times, want 2", next.calls)
	}
}

// signedPOSTNonce is a signed InvokeRun request with the given expiry and nonce.
func signedPOSTNonce(t *testing.T, priv ed25519.PrivateKey, expiry time.Time, nonce string) *http.Request {
	t.Helper()
	body := []byte(`{}`)
	req := signedPOST(t, priv, "aud", rpcPath, body, expiry)
	mustSign(priv, callerauth.Request{
		Audience: "aud", Method: req.Method, Path: req.URL.EscapedPath(), Body: body, Expiry: expiry, Nonce: nonce,
	}).Set(req.Header)
	return req
}
