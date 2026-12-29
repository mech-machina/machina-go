package x402

import "encoding/json"

// PaymentRequirements is the x402 v1 shape a resource server returns on its initial 402
// response — "what would satisfy payment for this request." Field names and JSON tags match the
// v1 spec (specs/transports-v1/http.md in x402-foundation/x402) exactly, since this is wire
// format a generic x402 client parses without knowing anything about Machina.
type PaymentRequirements struct {
	Scheme            string          `json:"scheme"`
	Network           string          `json:"network"`
	MaxAmountRequired string          `json:"maxAmountRequired"`
	Resource          string          `json:"resource"`
	Description       string          `json:"description,omitempty"`
	MimeType          string          `json:"mimeType,omitempty"`
	PayTo             string          `json:"payTo"`
	MaxTimeoutSeconds int             `json:"maxTimeoutSeconds,omitempty"`
	Asset             string          `json:"asset"`
	Extra             json.RawMessage `json:"extra,omitempty"`
}

// PaymentPayload is what a client sends back on X-PAYMENT: which requirement it's satisfying,
// plus the scheme-specific signed authorization. Payload's shape depends on (Scheme, Network) —
// e.g. the "exact" scheme on an EVM network carries an EIP-3009 transferWithAuthorization
// signature — so this package treats it as opaque bytes and hands it to Facilitator unexamined.
type PaymentPayload struct {
	X402Version int             `json:"x402Version"`
	Scheme      string          `json:"scheme"`
	Network     string          `json:"network"`
	Payload     json.RawMessage `json:"payload"`
}

// VerifyResult is a facilitator's (or a local verifier's) answer to "is this payload valid for
// these requirements" — before any funds move.
type VerifyResult struct {
	IsValid       bool   `json:"isValid"`
	InvalidReason string `json:"invalidReason,omitempty"`
	Payer         string `json:"payer,omitempty"`
}

// SettlementResult is a facilitator's answer to "did the payment actually land on-chain" —
// echoed back to the client on X-PAYMENT-RESPONSE.
type SettlementResult struct {
	Success     bool   `json:"success"`
	ErrorReason string `json:"errorReason,omitempty"`
	Payer       string `json:"payer,omitempty"`
	Transaction string `json:"transaction,omitempty"`
	Network     string `json:"network,omitempty"`
}
