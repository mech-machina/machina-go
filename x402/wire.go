package x402

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
)

// PaymentHeader and PaymentResponseHeader are the v1 header names, kept exported for existing
// callers and tests written against v1 directly (e.g. a caller that knows it only ever talks to
// v1 clients and wants to set the header itself without going through RequirePayment's
// negotiation). New code should generally not need these — RequirePayment negotiates the right
// header set per request; see version.go.
const (
	PaymentHeader         = headerV1Payment
	PaymentResponseHeader = headerV1PaymentResponse
)

// encodePaymentRequirements is what a 402 response body carries: base64(JSON(reqs)), per spec —
// a resource server MAY offer several acceptable requirements; this package always offers one
// (the route's configured price), which covers every use this platform has today. The wire body
// shape (an "accepts" array plus x402Version) is the same across v1 and v2 as far as this
// package's research could confirm; only the HEADER carrying it differs by version (see
// version.go) — encodePaymentRequirements takes the version purely to stamp the right
// x402Version int into the body.
func encodePaymentRequirements(v SpecVersion, reqs PaymentRequirements) ([]byte, error) {
	version := 1
	if v == SpecV2 {
		version = 2
	}
	body, err := json.Marshal(struct {
		X402Version int                   `json:"x402Version"`
		Accepts     []PaymentRequirements `json:"accepts"`
	}{X402Version: version, Accepts: []PaymentRequirements{reqs}})
	if err != nil {
		return nil, fmt.Errorf("x402: encoding payment requirements: %w", err)
	}
	return body, nil
}

// decodePaymentPayload reads the client's payment header off an inbound request — whichever
// header name matches the version requestVersion detected. Returns (SpecUnknown, nil, nil) if
// neither header is present — callers distinguish "no payment presented" (triggers the 402
// challenge) from "payment presented but malformed" (a real 400).
func decodePaymentPayload(header http.Header) (SpecVersion, *PaymentPayload, error) {
	v := requestVersion(header)
	if v == SpecUnknown {
		return SpecUnknown, nil, nil
	}
	raw := header.Get(paymentHeaderName(v))
	body, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return v, nil, fmt.Errorf("x402: decoding %s: %w", paymentHeaderName(v), err)
	}
	var p PaymentPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return v, nil, fmt.Errorf("x402: decoding payment payload: %w", err)
	}
	return v, &p, nil
}

// encodeSettlementResult sets the version-appropriate payment-response header on the outbound
// response — base64(JSON(result)), per spec, so a generic x402 client can confirm settlement
// without knowing anything Machina-specific.
func encodeSettlementResult(header http.Header, v SpecVersion, result SettlementResult) error {
	body, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("x402: encoding settlement result: %w", err)
	}
	header.Set(responseHeaderName(v), base64.StdEncoding.EncodeToString(body))
	return nil
}
