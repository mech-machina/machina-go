package x402

import (
	"encoding/json"
	"net/http"
)

// Options configures RequirePayment.
type Options struct {
	// Pricer decides the PaymentRequirements a given request must satisfy — see pricing.go for
	// StaticPricer (flat per-route price) and MeteredPricer (usage-based). Required.
	Pricer Pricer

	// Facilitator verifies and settles payments — either a hosted one (HTTPFacilitator) or a
	// self-hosted one (LocalFacilitator). Required.
	Facilitator Facilitator

	// ResourceID returns the identifier this request represents for resource-binding purposes —
	// defaults to r.URL.Path if nil. The verified PaymentPayload's requirements.Resource (echoed
	// back from what Pricer produced) is compared against this value; a mismatch is rejected
	// even if the Facilitator itself reports the payload as otherwise valid. This is the check
	// that closes the resource-binding gap documented in doc.go — do not make ResourceID a
	// constant across routes sharing one Facilitator/Pricer, or every route becomes payable with
	// a payment authorized for any other.
	//
	// r.URL.Path is the wrong default for a JSON-RPC-framed service (all MCP tool calls hit one
	// path) — see RequireToolPayment in mcp.go, which supplies a tool-name-aware ResourceID and
	// Pricer instead of using RequirePayment's plain path default directly.
	ResourceID func(r *http.Request) string
}

// RequirePayment wraps next so it is only reached once a valid, settled x402 payment has been
// presented for the request — see doc.go for why this has to be net/http middleware rather than
// a connect.Interceptor, and why that scopes it to transports that carry real HTTP status
// (Connect JSON/binary, plain HTTP — not gRPC or gRPC-Web).
//
// Flow, per spec (version-negotiated per request — see version.go): no payment header of either
// version -> respond 402 with the route's PaymentRequirements, challenging with both header
// conventions so either a v1 or v2 client can retry correctly; header present but malformed ->
// 400; header present and well-formed -> Facilitator.Verify, checking resource-binding
// independently of what the Facilitator itself reports -> on success, Facilitator.Settle ->
// the version-appropriate payment-response header set on the response, a Receipt attached to the
// request's context, and next is called.
func RequirePayment(next http.Handler, opts Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs, err := opts.Pricer.Price(r)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if reqs.Resource == "" {
			reqs.Resource = resourceID(opts, r)
		}

		version, payload, err := decodePaymentPayload(r.Header)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if payload == nil {
			writeChallenge(w, version, reqs)
			return
		}

		verified, err := opts.Facilitator.Verify(r.Context(), *payload, reqs)
		if err != nil {
			writeError(w, http.StatusBadGateway, "x402: facilitator verify failed: "+err.Error())
			return
		}
		if !verified.IsValid {
			writeChallenge(w, version, reqs)
			return
		}
		// Resource binding: re-check independently of the Facilitator's own answer — a
		// Facilitator that validated signature/amount/scheme correctly says nothing about
		// whether this payload was authorized for THIS request. See doc.go's "Resource binding".
		if got := resourceID(opts, r); got != reqs.Resource {
			writeError(w, http.StatusForbidden, "x402: payment not authorized for this resource")
			return
		}

		settled, err := opts.Facilitator.Settle(r.Context(), *payload, reqs)
		if err != nil {
			writeError(w, http.StatusBadGateway, "x402: facilitator settle failed: "+err.Error())
			return
		}
		if !settled.Success {
			writeError(w, http.StatusPaymentRequired, "x402: settlement failed: "+settled.ErrorReason)
			return
		}

		if err := encodeSettlementResult(w.Header(), version, *settled); err != nil {
			// Settlement already succeeded — funds moved — so failing the response over a header
			// encoding error would leave the caller paid but unserved. Serve the request anyway;
			// the client can still observe success via the resource body.
			_ = err
		}

		ctx := WithReceipt(r.Context(), Receipt{
			Payer:        settled.Payer,
			Transaction:  settled.Transaction,
			Network:      settled.Network,
			Requirements: reqs,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func resourceID(opts Options, r *http.Request) string {
	if opts.ResourceID != nil {
		return opts.ResourceID(r)
	}
	return r.URL.Path
}

// writeChallenge writes the 402 response. When version is SpecUnknown (the normal first-contact
// case — no payment header presented yet), it sets BOTH v1's and v2's header-level challenge
// signal (v1 has none beyond the body; v2's Payment-Required header is set) so a client of
// either version has what it needs without this package guessing which one it's talking to.
func writeChallenge(w http.ResponseWriter, version SpecVersion, reqs PaymentRequirements) {
	body, err := encodePaymentRequirements(version, reqs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if version != SpecV1 {
		w.Header().Set(headerV2PaymentRequired, "true")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusPaymentRequired)
	_, _ = w.Write(body)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: msg})
}
