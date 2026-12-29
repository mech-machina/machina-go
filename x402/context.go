package x402

import "context"

// Receipt is what a successfully-settled call leaves behind for the wrapped handler — mirrors
// rpc/authn's WithIdentity/FromContext pattern (packages/go/rpc/authn/http.go) for the same
// reason: a handler downstream of RequirePayment may need to know who paid and how, e.g. to
// record it against a quota or log it for reconciliation.
type Receipt struct {
	Payer        string
	Transaction  string
	Network      string
	Requirements PaymentRequirements
}

type contextKey struct{}

// WithReceipt attaches a settled call's Receipt to ctx — RequirePayment does this before calling
// the wrapped handler.
func WithReceipt(ctx context.Context, r Receipt) context.Context {
	return context.WithValue(ctx, contextKey{}, &r)
}

// FromContext returns the Receipt RequirePayment attached, if any. ok is false for a request that
// reached the handler without going through payment middleware at all (e.g. a free route on the
// same mux).
func FromContext(ctx context.Context) (r Receipt, ok bool) {
	v, ok := ctx.Value(contextKey{}).(*Receipt)
	if !ok || v == nil {
		return Receipt{}, false
	}
	return *v, true
}
