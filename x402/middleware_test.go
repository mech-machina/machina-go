package x402_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mech-machina/machina-go/x402"
)

// fakeFacilitator is the smallest possible Facilitator — enough to drive RequirePayment through
// its full challenge/verify/settle/receipt flow without a real chain or hosted facilitator.
type fakeFacilitator struct {
	valid   bool
	settled bool
}

func (f *fakeFacilitator) Verify(context.Context, x402.PaymentPayload, x402.PaymentRequirements) (*x402.VerifyResult, error) {
	return &x402.VerifyResult{IsValid: f.valid, Payer: "0xpayer"}, nil
}

func (f *fakeFacilitator) Settle(context.Context, x402.PaymentPayload, x402.PaymentRequirements) (*x402.SettlementResult, error) {
	return &x402.SettlementResult{Success: f.settled, Payer: "0xpayer", Transaction: "0xtx", Network: "eip155:8453"}, nil
}

func staticRequirements() x402.PaymentRequirements {
	return x402.PaymentRequirements{
		Scheme:            "exact",
		Network:           "eip155:8453",
		MaxAmountRequired: "10000",
		PayTo:             "0xrecipient",
		Asset:             "0xusdc",
	}
}

func TestRequirePayment_NoHeader_Returns402WithRequirements(t *testing.T) {
	served := false
	handler := x402.RequirePayment(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = true
	}), x402.Options{Pricer: x402.StaticPricer(staticRequirements()), Facilitator: &fakeFacilitator{}})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tools/expensive", nil))

	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusPaymentRequired)
	}
	if served {
		t.Fatal("wrapped handler was called without payment")
	}
	if rec.Body.Len() == 0 {
		t.Fatal("402 response body is empty; want encoded PaymentRequirements")
	}
}

func TestRequirePayment_ValidSettledPayment_ServesAndAttachesReceipt(t *testing.T) {
	var gotReceipt x402.Receipt
	var ok bool
	handler := x402.RequirePayment(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReceipt, ok = x402.FromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}), x402.Options{Pricer: x402.StaticPricer(staticRequirements()), Facilitator: &fakeFacilitator{valid: true, settled: true}})

	req := httptest.NewRequest(http.MethodGet, "/tools/expensive", nil)
	req.Header.Set(x402.PaymentHeader, "eyJ4NDAyVmVyc2lvbiI6MX0=") // base64 of {"x402Version":1}, enough to decode
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !ok {
		t.Fatal("handler did not see a Receipt in context")
	}
	if gotReceipt.Payer != "0xpayer" || gotReceipt.Transaction != "0xtx" {
		t.Fatalf("Receipt = %+v, want payer/tx from settlement", gotReceipt)
	}
	if rec.Header().Get(x402.PaymentResponseHeader) == "" {
		t.Fatal("X-Payment-Response header not set on a settled response")
	}
}

func TestRequirePayment_ResourceMismatch_Rejected(t *testing.T) {
	served := false
	reqs := staticRequirements()
	reqs.Resource = "/tools/cheap" // priced for a different route than the one being called
	handler := x402.RequirePayment(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = true
	}), x402.Options{
		Pricer:      x402.StaticPricer(reqs),
		Facilitator: &fakeFacilitator{valid: true, settled: true},
	})

	req := httptest.NewRequest(http.MethodGet, "/tools/expensive", nil)
	req.Header.Set(x402.PaymentHeader, "eyJ4NDAyVmVyc2lvbiI6MX0=")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (resource-binding rejection)", rec.Code, http.StatusForbidden)
	}
	if served {
		t.Fatal("wrapped handler was called for a payment authorized against a different resource")
	}
}

func TestRequirePayment_V2Header_RespondsWithV2ResponseHeader(t *testing.T) {
	handler := x402.RequirePayment(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), x402.Options{Pricer: x402.StaticPricer(staticRequirements()), Facilitator: &fakeFacilitator{valid: true, settled: true}})

	req := httptest.NewRequest(http.MethodGet, "/tools/expensive", nil)
	req.Header.Set("Payment-Signature", "eyJ4NDAyVmVyc2lvbiI6Mn0=") // base64 of {"x402Version":2}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Payment-Response") == "" {
		t.Fatal("a v2 caller should get Payment-Response, not X-Payment-Response")
	}
	if rec.Header().Get(x402.PaymentResponseHeader) != "" {
		t.Fatal("a v2 caller should not get the v1 response header")
	}
}

func TestRequirePayment_MeteredPricer_ScalesWithUnits(t *testing.T) {
	pricer := x402.MeteredPricer{
		Base:         x402.PaymentRequirements{Scheme: "exact", Network: "eip155:8453", PayTo: "0xrecipient", Asset: "0xusdc"},
		Units:        func(r *http.Request) (int64, error) { return 5, nil },
		PricePerUnit: "1000",
	}
	reqs, err := pricer.Price(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatalf("Price: %v", err)
	}
	if reqs.MaxAmountRequired != "5000" {
		t.Fatalf("MaxAmountRequired = %q, want 5000 (5 units * 1000)", reqs.MaxAmountRequired)
	}
}

func TestRequireToolPayment_ToolsListIsFree_ToolsCallIsGated(t *testing.T) {
	served := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served++ })

	prices := x402.StaticToolPrices{
		"expensive-tool": {Scheme: "exact", Network: "eip155:8453", MaxAmountRequired: "10000", PayTo: "0xrecipient", Asset: "0xusdc"},
	}
	handler := x402.RequireToolPayment(next, &fakeFacilitator{valid: true, settled: true}, prices)

	// tools/list must pass through free, no payment header at all.
	listBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "tools/list", "id": 1})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(listBody)))
	if rec.Code != http.StatusOK || served != 1 {
		t.Fatalf("tools/list: status=%d served=%d, want 200/1 (free discovery)", rec.Code, served)
	}

	// tools/call for a priced tool, no payment yet -> 402, tool handler not reached.
	callBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "method": "tools/call", "id": 2,
		"params": map[string]any{"name": "expensive-tool", "arguments": map[string]any{}},
	})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(callBody)))
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("unpaid tools/call: status = %d, want 402", rec.Code)
	}
	if served != 1 {
		t.Fatalf("tool handler was reached without payment (served=%d)", served)
	}

	// Same call, now with payment -> served, resource-bound to the tool name.
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(callBody))
	req.Header.Set(x402.PaymentHeader, "eyJ4NDAyVmVyc2lvbiI6MX0=")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || served != 2 {
		t.Fatalf("paid tools/call: status=%d served=%d, want 200/2", rec.Code, served)
	}
}

func TestRequireToolPayment_UnpricedTool_IsFree(t *testing.T) {
	served := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served = true })
	handler := x402.RequireToolPayment(next, &fakeFacilitator{}, x402.StaticToolPrices{})

	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "method": "tools/call", "id": 1,
		"params": map[string]any{"name": "free-tool", "arguments": map[string]any{}},
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body)))

	if rec.Code != http.StatusOK || !served {
		t.Fatalf("unpriced tool should pass through free: status=%d served=%v", rec.Code, served)
	}
}
