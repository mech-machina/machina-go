// Package callerauth authenticates callers of a service's RPCs by a per-request ed25519 signature. A caller
// signs the audience, method, path, body hash, expiry and nonce of its request; the account it acts as is
// derived from its public key by the chain's address rule, unless the request names one. The package holds
// both halves of the scheme: Sign for callers and Authenticator for the service, so the two cannot disagree
// on the signed bytes.
//
// Unlike package authn, whose delegation chains sign neither method nor path, a signature here is good for one
// request to one procedure, once.
//
// A request carries five headers (Machina-Public-Key, Machina-Audience, Machina-Expiry, Machina-Nonce,
// Machina-Signature) and, to act as an account it names, a sixth (Machina-Account).
// [Authenticator.Handler] wraps an RPC handler and sets the one principal header to that [Account], or to the
// one derived from the key; [Authenticator.VerifyToken] applies the same checks to a console sign-in token.
// With [WithRegistry], the key must also be one of the account's registered keys.
package callerauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// The signed-request headers. Each must appear exactly once on a request, except HeaderAccount, which
// may be absent.
//
// surface:ignore consts-untyped-closed-set these are http.Header keys, passed to net/http as strings.
const (
	// HeaderPublicKey carries the caller's 32-byte ed25519 public key, base64url without padding.
	HeaderPublicKey = "Machina-Public-Key"
	// HeaderAudience carries the audience the caller signed for, byte for byte.
	HeaderAudience = "Machina-Audience"
	// HeaderExpiry carries the signature's expiry, unix seconds in canonical decimal.
	HeaderExpiry = "Machina-Expiry"
	// HeaderNonce carries 1 to 64 characters of the base64url alphabet, unique per signature.
	HeaderNonce = "Machina-Nonce"
	// HeaderSignature carries the 64-byte ed25519 signature, base64url without padding.
	HeaderSignature = "Machina-Signature"
	// HeaderAccount optionally names the account the caller acts as, 40 lowercase hex characters. It is
	// covered by the signature, and needs a Registry.
	HeaderAccount = "Machina-Account"
)

// MaxExpiryAhead is how far past the server's clock an expiry may lie.
const MaxExpiryAhead = 60 * time.Second

// MaxBody is the largest request body the Authenticator reads; a larger one is refused with 413.
const MaxBody = 1 << 20

const (
	messageTag      = "machina-request-v1"
	messageTagV2    = "machina-request-v2"
	maxAudienceLen  = 256
	maxNonceLen     = 64
	maxExpiryLen    = 19
	accountBytes    = 20
	requestIDBytes  = 16
	nonceBytes      = 16
	sweepEvery      = int64(1)
	refusalText     = "unauthenticated"
	unavailableText = "unavailable"
	logCause        = "caller authentication refused"
	logUnavailable  = "caller authentication unavailable"
)

var (
	// ErrInvalidArgument is returned by New for an empty or malformed audience or a nil logger, and by
	// Sign for a request it cannot sign.
	ErrInvalidArgument = errors.New("callerauth: invalid argument")
	// ErrUnauthenticated is returned by VerifyToken for any token that does not authenticate. Its text
	// names the cause (never a key, nonce or signature).
	ErrUnauthenticated = errors.New("callerauth: unauthenticated")
	// ErrUnavailable is returned by VerifyToken when the Registry cannot be read.
	ErrUnavailable = errors.New("callerauth: key registry unavailable")
)

// Account is the account a key acts as: lowercase hex of the first 20 bytes of the SHA-256 of its
// ed25519 public key, 40 characters.
type Account string

// AccountOf returns the account of pub. It does not check that pub has the ed25519 length.
func AccountOf(pub ed25519.PublicKey) Account {
	sum := sha256.Sum256(pub)
	return Account(hex.EncodeToString(sum[:accountBytes]))
}

// Request is what a signature covers besides the key that makes it.
type Request struct {
	Audience string
	// Method is the HTTP method, uppercase as sent.
	Method string
	// Path is the URL path as sent, in escaped form, without query string or fragment.
	Path string
	// Body is the request body as sent on the wire; nil signs an empty body.
	Body []byte
	// Expiry is truncated to whole seconds.
	Expiry time.Time
	Nonce  string
	// Account names the account to act as, empty for the key's own. When set it is signed last, under the
	// version 2 tag.
	Account Account
}

// Headers are the signed-request header values of one signature; Account is empty unless the request names one.
type Headers struct {
	PublicKey string
	Audience  string
	Expiry    string
	Nonce     string
	Signature string
	Account   Account
}

// Sign signs r with key. It fails, with an error wrapping ErrInvalidArgument, when key is not an ed25519
// private key or a field of r is outside the header value forms (a set Account is 40 lowercase hex
// characters). It does not check the expiry window.
func Sign(key ed25519.PrivateKey, r Request) (Headers, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Headers{}, fmt.Errorf("%w: private key must be %d bytes", ErrInvalidArgument, ed25519.PrivateKeySize)
	}
	if !validAudience(r.Audience) {
		return Headers{}, fmt.Errorf("%w: audience must be 1 to %d visible ASCII characters", ErrInvalidArgument, maxAudienceLen)
	}
	if !validNonce(r.Nonce) {
		return Headers{}, fmt.Errorf("%w: nonce must be 1 to %d base64url characters", ErrInvalidArgument, maxNonceLen)
	}
	if r.Account != "" && !validAccount(string(r.Account)) {
		return Headers{}, fmt.Errorf("%w: account must be %d lowercase hex characters", ErrInvalidArgument, 2*accountBytes)
	}
	expiry := strconv.FormatInt(r.Expiry.Unix(), 10)
	sum := sha256.Sum256(r.Body)
	msg := signedMessage(r.Audience, r.Method, r.Path, sum[:], expiry, r.Nonce, r.Account)
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return Headers{}, fmt.Errorf("%w: private key has no ed25519 public key", ErrInvalidArgument)
	}
	return Headers{
		PublicKey: base64.RawURLEncoding.EncodeToString(pub),
		Audience:  r.Audience,
		Expiry:    expiry,
		Nonce:     r.Nonce,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, msg)),
		Account:   r.Account,
	}, nil
}

// signedMessage frames the signed fields, each as 4 big-endian length bytes then its bytes. A named
// account is appended under the version 2 tag.
func signedMessage(audience, method, path string, bodyHash []byte, expiry, nonce string, account Account) []byte {
	fields := [][]byte{
		[]byte(messageTag), []byte(audience), []byte(method), []byte(path), bodyHash, []byte(expiry), []byte(nonce),
	}
	if account != "" {
		fields[0] = []byte(messageTagV2)
		fields = append(fields, []byte(account))
	}
	var out []byte
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f))) //nolint:gosec // field lengths are far below 4 GiB
		out = append(out, f...)
	}
	return out
}

func validAudience(s string) bool {
	if len(s) < 1 || len(s) > maxAudienceLen {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validNonce(s string) bool {
	if len(s) < 1 || len(s) > maxNonceLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !isAlnum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func validAccount(s string) bool {
	if len(s) != 2*accountBytes {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// NewNonce returns a fresh random nonce: 16 bytes, base64url without padding.
func NewNonce() string {
	b := make([]byte, nonceBytes)
	_, _ = rand.Read(b) // never fails on Go 1.24+
	return base64.RawURLEncoding.EncodeToString(b)
}

// Set replaces the signed-request headers in dst with h's values; an empty Account removes HeaderAccount.
func (h Headers) Set(dst http.Header) {
	dst.Set(HeaderPublicKey, h.PublicKey)
	dst.Set(HeaderAudience, h.Audience)
	dst.Set(HeaderExpiry, h.Expiry)
	dst.Set(HeaderNonce, h.Nonce)
	dst.Set(HeaderSignature, h.Signature)
	if h.Account == "" {
		dst.Del(HeaderAccount)
		return
	}
	dst.Set(HeaderAccount, string(h.Account))
}

// Token returns h as a console sign-in token: the values in the order public key, audience, expiry,
// nonce, signature, joined by single spaces. A token names no account: Account is left out, so a
// signature that covers one does not verify as a token.
func (h Headers) Token() string {
	return strings.Join([]string{h.PublicKey, h.Audience, h.Expiry, h.Nonce, h.Signature}, " ")
}

// Authenticator verifies signed requests for one audience. It remembers each verified nonce until its
// expiry passes, in process memory, so a signature is accepted once. It is safe for concurrent use. A zero
// Authenticator is not usable: build it with New.
type Authenticator struct {
	audience string
	logger   *slog.Logger
	nonces   nonceMemory
	registry Registry
}

// Registry is where an account's device keys are looked up.
type Registry interface {
	// DeviceKeys returns the keys that may sign for account, none for an unknown account.
	DeviceKeys(ctx context.Context, account Account) ([]ed25519.PublicKey, error)
}

// Option configures New.
//
// surface:ignore ctor-option-closure one optional dependency; matches the Option form of runapi and client.
type Option func(*Authenticator)

// WithRegistry makes the signing key required to be among registry's keys for the named or derived account,
// read on every request. A nil registry changes nothing.
func WithRegistry(registry Registry) Option {
	return func(a *Authenticator) {
		if registry != nil {
			a.registry = registry
		}
	}
}

// New returns an Authenticator that accepts signatures for audience, 1 to 256 visible ASCII characters,
// and logs each refusal's cause to logger. A bad audience or a nil logger returns an error wrapping
// ErrInvalidArgument. It does no I/O.
func New(audience string, logger *slog.Logger, opts ...Option) (*Authenticator, error) {
	if !validAudience(audience) {
		return nil, fmt.Errorf("%w: audience must be 1 to %d visible ASCII characters", ErrInvalidArgument, maxAudienceLen)
	}
	if logger == nil {
		return nil, fmt.Errorf("%w: logger is required", ErrInvalidArgument)
	}
	a := &Authenticator{audience: audience, logger: logger}
	for _, opt := range opts {
		opt(a)
	}
	return a, nil
}

// nonceKey scopes a nonce to the key that signed it.
type nonceKey struct {
	pub   [ed25519.PublicKeySize]byte
	nonce string
}

// nonceMemory holds accepted nonces until their expiry second has passed. The zero value is ready.
type nonceMemory struct {
	mu        sync.Mutex
	seen      map[nonceKey]int64
	lastSweep int64
}

// record notes (pub, nonce) as used until expiry (unix seconds) and returns why it cannot, empty once
// recorded. It reads the clock, checks and records in one critical section, so no sweep that drops an
// earlier use can run in between; expired entries are swept at most once per second.
func (m *nonceMemory) record(pub ed25519.PublicKey, nonce string, expiry int64) string {
	var k nonceKey
	copy(k.pub[:], pub)
	k.nonce = nonce
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().Unix()
	if expiry < now {
		return "expiry outside window"
	}
	if m.seen == nil {
		m.seen = make(map[nonceKey]int64)
	}
	if now-m.lastSweep >= sweepEvery {
		for key, exp := range m.seen {
			if exp < now {
				delete(m.seen, key)
			}
		}
		m.lastSweep = now
	}
	if exp, used := m.seen[k]; used && exp >= now {
		return "nonce replayed"
	}
	m.seen[k] = expiry
	return ""
}

// refusal is the internal cause of a failed verification. Its text is a fixed phrase, never a secret.
type refusal struct {
	cause   string
	account Account
}

func (e *refusal) Error() string { return e.cause }

// registryFailure is a Registry read that failed while verifying a caller acting as account.
type registryFailure struct {
	account Account
	err     error
}

func (e *registryFailure) Error() string { return "key registry read failed" }

// headerValues are the header strings of one request, as received; account is empty unless named.
type headerValues struct {
	publicKey, audience, expiry, nonce, signature string
	account                                       Account
}

// verify runs the checks in order: parse, audience, expiry window, signature, registry, then nonce.
func (a *Authenticator) verify(ctx context.Context, h headerValues, method, path string,
	bodyHash []byte) (Account, error) {
	pub, sig, expiry, err := parseValues(h)
	if err != nil {
		return "", err
	}
	account := AccountOf(pub)
	if h.audience != a.audience {
		return "", &refusal{"audience mismatch", account}
	}
	now := time.Now().Unix()
	if expiry < now || expiry > now+int64(MaxExpiryAhead/time.Second) {
		return "", &refusal{"expiry outside window", account}
	}
	msg := signedMessage(h.audience, method, path, bodyHash, h.expiry, h.nonce, h.account)
	if !ed25519.Verify(pub, msg, sig) {
		return "", &refusal{"bad signature", account}
	}
	if h.account != "" {
		account = h.account
	}
	if err := a.checkRegistry(ctx, pub, account, h.account != ""); err != nil {
		return "", err
	}
	// Last, so that a request refused or unanswered above is not turned into a replay.
	if cause := a.nonces.record(pub, h.nonce, expiry); cause != "" {
		return "", &refusal{cause, account}
	}
	return account, nil
}

// checkRegistry reports whether pub may sign for account. Without a Registry no account can be named.
func (a *Authenticator) checkRegistry(ctx context.Context, pub ed25519.PublicKey, account Account, isNamed bool) error {
	if a.registry == nil {
		if isNamed {
			return &refusal{"account named without a key registry", account}
		}
		return nil
	}
	keys, err := a.registry.DeviceKeys(ctx, account)
	if err != nil {
		return &registryFailure{account: account, err: err}
	}
	if !slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(pub) }) {
		return &refusal{"key not registered for account", account}
	}
	return nil
}

func parseValues(h headerValues) (pub ed25519.PublicKey, sig []byte, expiry int64, err error) {
	key, kerr := base64.RawURLEncoding.DecodeString(h.publicKey)
	if kerr != nil || len(key) != ed25519.PublicKeySize {
		return nil, nil, 0, &refusal{cause: "malformed public key"}
	}
	pub = ed25519.PublicKey(key)
	account := AccountOf(pub)
	sig, serr := base64.RawURLEncoding.DecodeString(h.signature)
	if serr != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, 0, &refusal{"malformed signature", account}
	}
	if !validAudience(h.audience) {
		return nil, nil, 0, &refusal{"malformed audience", account}
	}
	if !validNonce(h.nonce) {
		return nil, nil, 0, &refusal{"malformed nonce", account}
	}
	expiry, ok := parseExpiry(h.expiry)
	if !ok {
		return nil, nil, 0, &refusal{"malformed expiry", account}
	}
	return pub, sig, expiry, nil
}

// parseExpiry accepts canonical decimal only: digits, no sign, no leading zero unless "0", at most 19 characters.
func parseExpiry(s string) (int64, bool) {
	if len(s) < 1 || len(s) > maxExpiryLen || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// VerifyToken checks a console sign-in token as a signature of a POST to path with an empty body, with the
// same audience, expiry, signature, registry and nonce checks as a request, and returns the account derived
// from its key. A token that does not verify returns an error wrapping ErrUnauthenticated; an unreadable
// Registry returns one wrapping ErrUnavailable and the Registry's error. The cause is logged.
func (a *Authenticator) VerifyToken(ctx context.Context, token, path string) (Account, error) {
	parts := strings.Split(token, " ")
	if len(parts) != 5 {
		return "", a.refuse(ctx, path, "", &refusal{cause: "token is not five values"})
	}
	h := headerValues{publicKey: parts[0], audience: parts[1], expiry: parts[2], nonce: parts[3], signature: parts[4]}
	sum := sha256.Sum256(nil)
	account, err := a.verify(ctx, h, http.MethodPost, path, sum[:])
	if err != nil {
		return "", a.refuse(ctx, path, "", err)
	}
	return account, nil
}

// refuse logs err, a Registry failure at Error and anything else at Warn, and returns the error
// VerifyToken reports. requestID is empty for a token.
func (a *Authenticator) refuse(ctx context.Context, path, requestID string, err error) error {
	cause, account := causeOf(err)
	attrs := []any{"cause", cause, "path", path}
	if requestID != "" {
		attrs = append(attrs, "request_id", requestID)
	}
	if account != "" {
		attrs = append(attrs, "account", string(account))
	}
	var failure *registryFailure
	if errors.As(err, &failure) {
		a.logger.ErrorContext(ctx, logUnavailable, append(attrs, "error", failure.err)...)
		return fmt.Errorf("%w: %w", ErrUnavailable, failure.err)
	}
	a.logger.WarnContext(ctx, logCause, attrs...)
	return fmt.Errorf("%w: %s", ErrUnauthenticated, cause)
}

func causeOf(err error) (string, Account) {
	var r *refusal
	if errors.As(err, &r) {
		return r.cause, r.account
	}
	var f *registryFailure
	if errors.As(err, &f) {
		return f.Error(), f.account
	}
	return "internal failure", ""
}

// Handler returns next behind authentication. Any inbound principal header is removed. A request with a
// body over MaxBody is answered 413; one that does not verify is answered UNAUTHENTICATED, and one whose
// keys cannot be read from the Registry UNAVAILABLE, both in the protocol the request used, with an
// ErrorInfo in domain (the error domain of the service next serves) and a fresh request_id. A verified
// request reaches next with its body intact and principalHeader set to its account: the one it names in
// HeaderAccount, or else the one derived from its key.
func (a *Authenticator) Handler(domain, principalHeader string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(principalHeader)
		var raw []byte
		if r.Body != nil {
			var err error
			raw, err = io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
			if err != nil {
				a.deny(w, r, domain, &refusal{cause: "body unreadable"})
				return
			}
		}
		if len(raw) > MaxBody {
			writeTooLarge(w)
			return
		}
		account, err := a.verifyRequest(r, raw)
		if err != nil {
			a.deny(w, r, domain, err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		r.Header.Set(principalHeader, string(account))
		next.ServeHTTP(w, r)
	})
}

func (a *Authenticator) verifyRequest(r *http.Request, body []byte) (Account, error) {
	var vals [5]string
	for i, name := range []string{HeaderPublicKey, HeaderAudience, HeaderExpiry, HeaderNonce, HeaderSignature} {
		v := r.Header.Values(name)
		if len(v) != 1 {
			return "", &refusal{cause: "header " + name + " not present exactly once"}
		}
		vals[i] = v[0]
	}
	h := headerValues{publicKey: vals[0], audience: vals[1], expiry: vals[2], nonce: vals[3], signature: vals[4]}
	account, err := accountValue(r.Header)
	if err != nil {
		return "", err
	}
	h.account = account
	sum := sha256.Sum256(body)
	return a.verify(r.Context(), h, r.Method, r.URL.EscapedPath(), sum[:])
}

// accountValue returns the account hdr names, empty when HeaderAccount is absent.
func accountValue(hdr http.Header) (Account, error) {
	v := hdr.Values(HeaderAccount)
	if len(v) == 0 {
		return "", nil
	}
	if len(v) != 1 || !validAccount(v[0]) {
		return "", &refusal{cause: "malformed account header"}
	}
	return Account(v[0]), nil
}

func writeTooLarge(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_, _ = io.WriteString(w, `{"code":"resource_exhausted","message":"request body too large"}`)
}

// denial is what a refused request is answered with, whatever its protocol. code numbers are gRPC's.
type denial struct {
	code    connect.Code
	message string
	status  int
	reason  string
}

func denialFor(cause error) denial {
	var failure *registryFailure
	if errors.As(cause, &failure) {
		return denial{connect.CodeUnavailable, unavailableText, http.StatusServiceUnavailable, "REGISTRY_UNAVAILABLE"}
	}
	return denial{connect.CodeUnauthenticated, refusalText, http.StatusUnauthorized, "UNAUTHENTICATED"}
}

// deny logs the cause and answers UNAUTHENTICATED or UNAVAILABLE in the request's protocol.
func (a *Authenticator) deny(w http.ResponseWriter, r *http.Request, domain string, cause error) {
	idBytes := make([]byte, requestIDBytes)
	_, _ = rand.Read(idBytes) // never fails on Go 1.24+
	requestID := hex.EncodeToString(idBytes)
	_ = a.refuse(r.Context(), r.URL.EscapedPath(), requestID, cause)

	d := denialFor(cause)
	info := &errdetails.ErrorInfo{Reason: d.reason, Domain: domain, Metadata: map[string]string{"request_id": requestID}}
	detail, derr := connect.NewErrorDetail(info)
	if derr != nil {
		a.logger.ErrorContext(r.Context(), "encode refusal detail", "error", derr, "request_id", requestID)
		detail = nil
	}
	ct := r.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "application/connect+"):
		writeConnectStream(w, ct, d, detail, info)
	case strings.HasPrefix(ct, "application/grpc"):
		a.writeGRPC(w, r, ct, d, info)
	default:
		writeConnectUnary(w, d, detail, info)
	}
}

type wireDetail struct {
	Type  string          `json:"type"`
	Value string          `json:"value"`
	Debug json.RawMessage `json:"debug,omitempty"`
}

type wireError struct {
	Code    string       `json:"code"`
	Message string       `json:"message"`
	Details []wireDetail `json:"details,omitempty"`
}

func newWireError(den denial, detail *connect.ErrorDetail, info *errdetails.ErrorInfo) wireError {
	e := wireError{Code: den.code.String(), Message: den.message}
	if detail == nil {
		return e
	}
	d := wireDetail{Type: detail.Type(), Value: base64.RawStdEncoding.EncodeToString(detail.Bytes())}
	if dbg, err := protojson.Marshal(info); err == nil {
		d.Debug = dbg
	}
	e.Details = []wireDetail{d}
	return e
}

func writeConnectUnary(w http.ResponseWriter, den denial, detail *connect.ErrorDetail, info *errdetails.ErrorInfo) {
	body, err := json.Marshal(newWireError(den, detail, info))
	if err != nil {
		http.Error(w, den.message, den.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(den.status)
	_, _ = w.Write(body)
}

// writeConnectStream writes one end-of-stream frame: flag 0x02, 4-byte length, JSON {"error":{...}}.
// It answers with the request's contentType, which a Connect client requires to match its codec.
func writeConnectStream(w http.ResponseWriter, contentType string, den denial, detail *connect.ErrorDetail,
	info *errdetails.ErrorInfo) {
	payload, err := json.Marshal(struct {
		Error wireError `json:"error"`
	}{newWireError(den, detail, info)})
	if err != nil {
		http.Error(w, den.message, den.status)
		return
	}
	frame := []byte{0x02}
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(payload))) //nolint:gosec // payload is a few hundred bytes
	frame = append(frame, payload...)
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame)
}

// writeGRPC answers with a trailers-only response: grpc-status in the header map.
func (a *Authenticator) writeGRPC(w http.ResponseWriter, r *http.Request, contentType string, den denial,
	info *errdetails.ErrorInfo) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Grpc-Status", strconv.Itoa(int(den.code)))
	w.Header().Set("Grpc-Message", den.message)
	if packed, err := anypb.New(info); err == nil {
		code := int32(den.code) //nolint:gosec // RPC codes are 1 to 16
		st := &status.Status{Code: code, Message: den.message, Details: []*anypb.Any{packed}}
		if raw, merr := proto.Marshal(st); merr == nil {
			w.Header().Set("Grpc-Status-Details-Bin", base64.RawStdEncoding.EncodeToString(raw))
		} else {
			a.logger.ErrorContext(r.Context(), "encode grpc status", "error", merr)
		}
	} else {
		a.logger.ErrorContext(r.Context(), "encode grpc detail", "error", err)
	}
	w.WriteHeader(http.StatusOK)
}
