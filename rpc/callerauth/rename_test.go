package callerauth_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc/callerauth"
)

// TestHandler_RefusesTheOldHeaderNames pins that a correctly signed request under the Catalyst-* names the scheme
// had before it moved here is refused.
func TestHandler_RefusesTheOldHeaderNames(t *testing.T) {
	_, priv := newKey(t)
	h, next := setup(t)
	req := signedPOST(t, priv, "aud", rpcPath, []byte(`{}`), time.Now().Add(30*time.Second))
	old := http.Header{"Content-Type": {"application/json"}}
	for name, values := range req.Header {
		old[strings.Replace(name, "Machina-", "Catalyst-", 1)] = values
	}
	req.Header = old
	wantUnauthenticated(t, serve(h, req), "catalyst.run.v1")
	if next.calls != 0 {
		t.Errorf("downstream called %d times", next.calls)
	}
}

// TestHandler_RefusesTheOldTag pins that the signature covers the scheme's own tag: the same fields signed under
// catalyst-request-v1 are refused, and under machina-request-v1 accepted.
func TestHandler_RefusesTheOldTag(t *testing.T) {
	pub, priv := newKey(t)
	for tag, want := range map[string]int{
		"catalyst-request-v1": http.StatusUnauthorized,
		"machina-request-v1":  http.StatusOK,
	} {
		t.Run(tag, func(t *testing.T) {
			h, _ := setup(t)
			body := []byte(`{}`)
			req := signedPOST(t, priv, "aud", rpcPath, body, time.Now().Add(30*time.Second))
			expiry := strconv.FormatInt(time.Now().Add(30*time.Second).Unix(), 10)
			sum := sha256.Sum256(body)
			var msg []byte
			for _, f := range [][]byte{
				[]byte(tag), []byte("aud"), []byte(http.MethodPost), []byte(rpcPath), sum[:], []byte(expiry), []byte("nonce"),
			} {
				msg = binary.BigEndian.AppendUint32(msg, uint32(len(f)))
				msg = append(msg, f...)
			}
			callerauth.Headers{
				PublicKey: base64.RawURLEncoding.EncodeToString(pub), Audience: "aud", Expiry: expiry, Nonce: "nonce",
				Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg)),
			}.Set(req.Header)
			if rec := serve(h, req); rec.Code != want {
				t.Errorf("status = %d, want %d; body %s", rec.Code, want, rec.Body)
			}
		})
	}
}
