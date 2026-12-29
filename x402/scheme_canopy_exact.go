package x402

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// CanopyNetworkExact is the "exact" scheme's network identifier for Conduit's own chain — this
// package's Path-B answer (see crypto-product-research/canopy-ai-gateway's x402-integration
// research) to "x402 is network/token/scheme-agnostic by design; a custom chain implements its
// own (scheme, network) pair" rather than requiring Conduit to masquerade as an EVM chain.
const CanopyNetworkExact = "canopy:conduit"

// CanopyTransferAuthorization is the scheme-specific payload CanopyExactScheme verifies —
// Ed25519's answer to EIP-3009's transferWithAuthorization: a one-time, expiring, signed
// authorization to move Amount of Asset from Payer to reqs.PayTo. It deliberately reuses the
// same Ed25519 keypair identity model already pervasive on this platform (rpc/authn's Chain,
// corpus's QueryRequest.Signature, canopy-core's PeerKey) rather than introducing new key
// material or a second identity system just for payment.
type CanopyTransferAuthorization struct {
	Payer       ed25519.PublicKey `json:"payer"`
	Amount      string            `json:"amount"` // base-unit integer, decimal string (see MeteredPricer)
	Asset       string            `json:"asset"`
	ValidAfter  time.Time         `json:"valid_after"`
	ValidBefore time.Time         `json:"valid_before"`
	Nonce       [16]byte          `json:"nonce"`
	Signature   []byte            `json:"signature"` // Payer's signature over signingBytes()
}

// SignCanopyTransfer builds and signs a CanopyTransferAuthorization — the client side of the
// Canopy-native exact scheme. A real client (an agent's Machina SDK, not this package) is
// expected to call this, wrap the result as a PaymentPayload, and attach it via RequirePayment's
// header conventions (see version.go) the same way any x402 client would.
func SignCanopyTransfer(priv ed25519.PrivateKey, payTo, amount, asset string, ttl time.Duration, nonce [16]byte) (*CanopyTransferAuthorization, error) {
	now := time.Now().UTC()
	a := &CanopyTransferAuthorization{
		Payer:       priv.Public().(ed25519.PublicKey),
		Amount:      amount,
		Asset:       asset,
		ValidAfter:  now,
		ValidBefore: now.Add(ttl),
		Nonce:       nonce,
	}
	a.Signature = ed25519.Sign(priv, a.signingBytes(payTo))
	return a, nil
}

// signingBytes is what Signature covers — length-prefixed/fixed-width fields in a canonical
// order, the same discipline rpc/authn's Assertion.signingBytes uses and for the same reason:
// ruling out encoding-ambiguity attacks without needing a general-purpose canonical encoder.
// payTo is included even though it isn't a struct field: it's supplied by the resource server's
// PaymentRequirements at verify time, and binding it into the signature is what stops a payload
// signed for one recipient being replayed against another.
func (a *CanopyTransferAuthorization) signingBytes(payTo string) []byte {
	var buf []byte
	buf = appendLP(buf, a.Payer)
	buf = appendLP(buf, []byte(payTo))
	buf = appendLP(buf, []byte(a.Amount))
	buf = appendLP(buf, []byte(a.Asset))
	buf = appendU64(buf, uint64(a.ValidAfter.UnixNano()))
	buf = appendU64(buf, uint64(a.ValidBefore.UnixNano()))
	buf = appendLP(buf, a.Nonce[:])
	return buf
}

func appendLP(buf, field []byte) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(field)))
	buf = append(buf, length[:]...)
	return append(buf, field...)
}

func appendU64(buf []byte, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return append(buf, b[:]...)
}

// CanopyExactScheme implements Scheme for (scheme="exact", network=CanopyNetworkExact). It needs
// no chain RPC to Verify — Ed25519 verification is entirely local, unlike EVM's exact scheme
// which at minimum needs authorizationState() to rule out an already-used nonce (see
// scheme_evm_exact.go) — a genuine advantage of the platform's own key model over borrowing EVM's.
type CanopyExactScheme struct {
	// SeenNonce, if non-nil, is consulted to reject a replayed authorization — this package
	// doesn't run a nonce store itself (same stance rpc/authn's doc.go takes on replay caches);
	// nil means Verify does not check for replay beyond the validity window, which is only safe
	// if Settle's Ledger independently enforces one-time-use (e.g. a chain-level nonce set).
	SeenNonce func(nonce [16]byte) (seen bool, err error)
}

func (s CanopyExactScheme) Verify(payload PaymentPayload, reqs PaymentRequirements) (*VerifyResult, error) {
	if payload.Scheme != "exact" || payload.Network != CanopyNetworkExact {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: scheme/network mismatch for CanopyExactScheme"}, nil
	}
	var auth CanopyTransferAuthorization
	if err := json.Unmarshal(payload.Payload, &auth); err != nil {
		return nil, fmt.Errorf("x402: decoding canopy transfer authorization: %w", err)
	}

	if !ed25519.Verify(auth.Payer, auth.signingBytes(reqs.PayTo), auth.Signature) {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: bad signature"}, nil
	}

	now := time.Now()
	if now.Before(auth.ValidAfter) || now.After(auth.ValidBefore) {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: authorization outside its validity window"}, nil
	}
	if auth.Asset != reqs.Asset {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: asset mismatch"}, nil
	}

	amount, ok := new(big.Int).SetString(auth.Amount, 10)
	if !ok {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: malformed amount"}, nil
	}
	required, ok := new(big.Int).SetString(reqs.MaxAmountRequired, 10)
	if !ok {
		return nil, fmt.Errorf("x402: malformed MaxAmountRequired %q in requirements", reqs.MaxAmountRequired)
	}
	if amount.Cmp(required) < 0 {
		return &VerifyResult{IsValid: false, InvalidReason: "x402: amount below required"}, nil
	}

	if s.SeenNonce != nil {
		seen, err := s.SeenNonce(auth.Nonce)
		if err != nil {
			return nil, fmt.Errorf("x402: checking nonce: %w", err)
		}
		if seen {
			return &VerifyResult{IsValid: false, InvalidReason: "x402: authorization already used"}, nil
		}
	}

	return &VerifyResult{IsValid: true, Payer: base64.StdEncoding.EncodeToString(auth.Payer)}, nil
}

func (s CanopyExactScheme) Settle(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements, ledger Ledger) (*SettlementResult, error) {
	tx, err := ledger.Submit(ctx, payload.Payload)
	if err != nil {
		return &SettlementResult{Success: false, ErrorReason: err.Error(), Network: payload.Network}, nil
	}
	var auth CanopyTransferAuthorization
	_ = json.Unmarshal(payload.Payload, &auth) // already validated by Verify; error here is unreachable
	return &SettlementResult{
		Success:     true,
		Payer:       base64.StdEncoding.EncodeToString(auth.Payer),
		Transaction: tx,
		Network:     payload.Network,
	}, nil
}

var _ Scheme = CanopyExactScheme{}
