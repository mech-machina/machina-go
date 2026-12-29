package x402

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// Facilitator is the pluggable seam for "actually check/settle this payment" — the same shape of
// decision packages/go/rpc makes for auth (see rpc.Authenticator): mechanism-agnostic at this
// package's level, so RequirePayment never needs to know whether a Facilitator is a hosted HTTP
// service, an in-process chain client, or a test double.
type Facilitator interface {
	// Verify checks payload against reqs — signature validity, scheme/network match, sufficient
	// amount — WITHOUT moving funds. RequirePayment calls this before serving the request.
	Verify(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements) (*VerifyResult, error)
	// Settle actually moves funds (broadcasts the authorized transfer) and reports the outcome.
	// RequirePayment calls this after a successful Verify and before calling the wrapped handler,
	// matching the spec's "settle before serving" convention.
	Settle(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements) (*SettlementResult, error)
}

// HTTPFacilitator is a Facilitator backed by a hosted facilitator service reachable over HTTP —
// Coinbase's, a community one (e.g. facilitator.x402.rs), or, eventually, a Canopy/Conduit-run
// one — speaking the facilitator's /verify and /settle endpoints per spec. This is the documented
// norm for a Go resource server: running your own facilitator is a separate, heavier undertaking
// this package doesn't attempt (see doc.go).
type HTTPFacilitator struct {
	// BaseURL is the facilitator's root, e.g. "https://facilitator.x402.rs" — /verify and
	// /settle are appended.
	BaseURL string
	// HTTPClient defaults to http.DefaultClient if nil.
	HTTPClient *http.Client
}

func (f *HTTPFacilitator) Verify(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements) (*VerifyResult, error) {
	var out VerifyResult
	if err := f.post(ctx, "/verify", payload, reqs, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (f *HTTPFacilitator) Settle(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements) (*SettlementResult, error) {
	var out SettlementResult
	if err := f.post(ctx, "/settle", payload, reqs, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (f *HTTPFacilitator) post(ctx context.Context, path string, payload PaymentPayload, reqs PaymentRequirements, out any) error {
	body, err := json.Marshal(struct {
		X402Version         int                 `json:"x402Version"`
		PaymentPayload      PaymentPayload      `json:"paymentPayload"`
		PaymentRequirements PaymentRequirements `json:"paymentRequirements"`
	}{X402Version: 1, PaymentPayload: payload, PaymentRequirements: reqs})
	if err != nil {
		return fmt.Errorf("x402: encoding facilitator request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("x402: building facilitator request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := f.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("x402: calling facilitator %s: %w", path, err)
	}
	defer resp.Body.Close()

	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("x402: decoding facilitator %s response: %w", path, err)
	}
	return nil
}

var _ Facilitator = (*HTTPFacilitator)(nil)
