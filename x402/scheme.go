package x402

import (
	"context"
	"fmt"
)

// Scheme verifies and settles one (scheme, network) pair's authorization format — x402's own
// design (per its docs) is that "exact" behaves completely differently on EVM (EIP-3009) than on
// Solana (SPL TransferChecked) than on a hypothetical Canopy network (Ed25519, see
// scheme_canopy_exact.go); Scheme is this package's seam for that per-(scheme,network)
// pluggability, mirrored on LocalFacilitator's Registry.
//
// A Scheme verifies structurally and cryptographically — signature validity, amount/recipient
// match, expiry window — entirely offline; it does NOT itself decide whether funds actually
// moved. That's Ledger's job (see below): Verify can run with no chain access at all, which is
// what makes local (non-hosted-facilitator) verification worth having.
type Scheme interface {
	// Verify checks payload's signature and claims against reqs, without touching a ledger.
	Verify(payload PaymentPayload, reqs PaymentRequirements) (*VerifyResult, error)
	// Settle submits the now-verified transfer to ledger and reports the outcome. Called only
	// after Verify has already succeeded — a Settle implementation is entitled to assume that.
	Settle(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements, ledger Ledger) (*SettlementResult, error)
}

// Ledger is the pluggable chain-access seam Settle uses to actually move funds — deliberately
// generic (not EVM- or Canopy-specific) so one LocalFacilitator can register schemes for several
// networks, each supplying its own Ledger. A real Canopy/Conduit Ledger implementation (backed by
// canopy-core's transaction submission) is intentionally NOT part of this package — it belongs
// wherever canopy-core's client lives, implementing this interface.
type Ledger interface {
	// Submit broadcasts the given scheme-specific authorization (the same bytes Scheme.Verify
	// already validated) and returns once it has either landed or definitively failed — Settle
	// implementations are expected to wait for confirmation, not just broadcast-and-return,
	// per the "fire-and-forget settlement" gap independent security research flagged (see
	// doc.go and the x402-security research notes this package's design is grounded in).
	Submit(ctx context.Context, authorization []byte) (txHash string, err error)
}

// Registry dispatches to the Scheme registered for a (scheme, network) pair — the mechanism
// LocalFacilitator uses instead of hardcoding which networks it supports.
type Registry struct {
	schemes map[string]Scheme
	ledgers map[string]Ledger
}

// NewRegistry returns an empty Registry; use Register to add (scheme, network) pairs.
func NewRegistry() *Registry {
	return &Registry{schemes: map[string]Scheme{}, ledgers: map[string]Ledger{}}
}

// Register associates scheme+network with the given Scheme implementation and the Ledger its
// Settle should use. Re-registering the same (scheme, network) replaces the prior entry.
func (r *Registry) Register(scheme, network string, s Scheme, ledger Ledger) {
	key := registryKey(scheme, network)
	r.schemes[key] = s
	r.ledgers[key] = ledger
}

func (r *Registry) lookup(scheme, network string) (Scheme, Ledger, error) {
	key := registryKey(scheme, network)
	s, ok := r.schemes[key]
	if !ok {
		return nil, nil, fmt.Errorf("x402: no Scheme registered for scheme=%q network=%q", scheme, network)
	}
	return s, r.ledgers[key], nil
}

func registryKey(scheme, network string) string { return scheme + "|" + network }
