package x402

import "context"

// LocalFacilitator is a self-hosted Facilitator: it answers Verify/Settle itself, by dispatching
// to whatever Scheme is registered for the request's (scheme, network) pair, instead of calling
// out to a hosted facilitator over HTTP (see HTTPFacilitator). This is the piece "self-hosted
// facilitator" in this package's earlier TODO meant: a Machina component that wants to run its
// own facilitator — most plausibly Conduit, verifying/settling payment in Canopy's own asset
// without depending on any external service being up — registers a Scheme (CanopyExactScheme,
// EVMExactScheme, or a future one) per network it accepts and hands this to RequirePayment as
// Options.Facilitator.
//
// LocalFacilitator does not make it unnecessary to ALSO support HTTPFacilitator: a component
// that wants to accept payment in an asset it has no Ledger for (say, Base USDC from an external
// x402-ecosystem agent) still needs a real hosted facilitator with actual RPC access to that
// chain. The two are meant to compose per network, not compete — a single Options.Facilitator
// value picks one policy for a given mounted route; a route wanting one network handled locally
// and another via a hosted facilitator needs a small Facilitator that dispatches between the two
// itself (straightforward given both satisfy the same interface, but not built here since no
// caller of this package needs it yet).
type LocalFacilitator struct {
	Registry *Registry
}

func (f *LocalFacilitator) Verify(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements) (*VerifyResult, error) {
	scheme, _, err := f.Registry.lookup(payload.Scheme, payload.Network)
	if err != nil {
		return &VerifyResult{IsValid: false, InvalidReason: err.Error()}, nil
	}
	return scheme.Verify(payload, reqs)
}

func (f *LocalFacilitator) Settle(ctx context.Context, payload PaymentPayload, reqs PaymentRequirements) (*SettlementResult, error) {
	scheme, ledger, err := f.Registry.lookup(payload.Scheme, payload.Network)
	if err != nil {
		return &SettlementResult{Success: false, ErrorReason: err.Error(), Network: payload.Network}, nil
	}
	if ledger == nil {
		return &SettlementResult{Success: false, ErrorReason: "x402: no Ledger registered for this network", Network: payload.Network}, nil
	}
	return scheme.Settle(ctx, payload, reqs, ledger)
}

var _ Facilitator = (*LocalFacilitator)(nil)
