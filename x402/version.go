package x402

import "net/http"

// SpecVersion selects which of x402's two live, mutually-incompatible header sets a call uses —
// see doc.go's "Spec version" section for why the spec itself doesn't settle this. RequirePayment
// negotiates per-request rather than picking one for a whole server: a resource server has no
// control over which version any given external caller's client library speaks, and rejecting
// one wholesale would just move the interop problem onto whichever caller guessed wrong.
type SpecVersion int

const (
	// SpecUnknown means no payment header of either version was found — the challenge case.
	SpecUnknown SpecVersion = iota
	SpecV1
	SpecV2
)

// v1 headers — X-Payment / X-Payment-Response — are also declared in wire.go as
// PaymentHeader/PaymentResponseHeader for backward compatibility with existing callers of this
// package; the constants here are the canonical names going forward.
const (
	headerV1Payment         = "X-Payment"
	headerV1PaymentResponse = "X-Payment-Response"

	// v2 renames the client->server header to Payment-Signature and adds a distinct
	// Payment-Required header for the server's own challenge (unused on the wire by this
	// package today — the challenge still travels in the 402 response BODY per both versions;
	// Payment-Required is v2's header-only variant some clients also check for, so
	// writeChallenge sets it alongside the body for a v2 caller — see requestVersion).
	headerV2PaymentSignature = "Payment-Signature"
	headerV2PaymentRequired  = "Payment-Required"
	headerV2PaymentResponse  = "Payment-Response"
)

// requestVersion detects which spec version an inbound request is speaking, from the payment
// header it actually presents. A request presenting NEITHER header is SpecUnknown — the normal
// first-contact case, not an error; RequirePayment challenges with both header conventions set
// (see writeChallenge) so either a v1 or v2 client can retry correctly without this package
// having to guess up front.
func requestVersion(header http.Header) SpecVersion {
	switch {
	case header.Get(headerV2PaymentSignature) != "":
		return SpecV2
	case header.Get(headerV1Payment) != "":
		return SpecV1
	default:
		return SpecUnknown
	}
}

// paymentHeaderName returns the header a client of the given version presents payment on.
func paymentHeaderName(v SpecVersion) string {
	if v == SpecV2 {
		return headerV2PaymentSignature
	}
	return headerV1Payment
}

// responseHeaderName returns the header RequirePayment echoes settlement results on, matching
// whichever version the request itself used.
func responseHeaderName(v SpecVersion) string {
	if v == SpecV2 {
		return headerV2PaymentResponse
	}
	return headerV1PaymentResponse
}
