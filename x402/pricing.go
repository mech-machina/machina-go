package x402

import (
	"fmt"
	"math/big"
	"net/http"
)

// Pricer decides what a given request must pay — the seam that used to be a bare
// `func(r *http.Request) PaymentRequirements` in Options.Requirements. It's promoted to an
// interface (with an error return) so pricing can depend on things that can fail to look up —
// a per-tool rate table, a remote pricing service, usage metering — without RequirePayment
// needing to know which.
type Pricer interface {
	Price(r *http.Request) (PaymentRequirements, error)
}

// PricerFunc adapts a plain function to Pricer.
type PricerFunc func(r *http.Request) (PaymentRequirements, error)

func (f PricerFunc) Price(r *http.Request) (PaymentRequirements, error) { return f(r) }

// StaticPricer charges the same PaymentRequirements for every request on the route it's mounted
// on — the simplest case (one MCP tool, one price; one REST endpoint, one price) and what
// Options.Requirements used to be limited to before Pricer existed.
type StaticPricer PaymentRequirements

func (p StaticPricer) Price(*http.Request) (PaymentRequirements, error) {
	return PaymentRequirements(p), nil
}

// MeteredPricer charges proportionally to some caller-defined unit count — request body size,
// tokens consumed, rows returned, whatever Units measures — rather than a flat per-call price.
// Amount arithmetic is done in math/big because the wire amount is a token's base-unit integer
// (e.g. USDC's 6-decimal base unit) and can legitimately exceed what a machine int safely holds
// once multiplied by a large unit count.
type MeteredPricer struct {
	// Base supplies every field except MaxAmountRequired, which MeteredPricer computes.
	Base PaymentRequirements
	// Units returns how many billable units this request represents. Called once per
	// unpaid/challenge attempt — for a request whose unit count can only be known AFTER doing
	// the work (e.g. tokens actually generated), price on the NEXT call instead (quote-then-
	// charge), since x402's challenge/pay/retry flow requires knowing the price before the
	// resource is served.
	Units func(r *http.Request) (int64, error)
	// PricePerUnit is the charge per unit, in the asset's base units, as a decimal string (so a
	// fractional per-unit price — common for token-metered pricing — doesn't need float math).
	PricePerUnit string
}

func (m MeteredPricer) Price(r *http.Request) (PaymentRequirements, error) {
	units, err := m.Units(r)
	if err != nil {
		return PaymentRequirements{}, fmt.Errorf("x402: metering units: %w", err)
	}
	rate, ok := new(big.Int).SetString(m.PricePerUnit, 10)
	if !ok {
		return PaymentRequirements{}, fmt.Errorf("x402: invalid PricePerUnit %q", m.PricePerUnit)
	}
	amount := new(big.Int).Mul(big.NewInt(units), rate)

	reqs := m.Base
	reqs.MaxAmountRequired = amount.String()
	return reqs, nil
}

var (
	_ Pricer = StaticPricer{}
	_ Pricer = MeteredPricer{}
	_ Pricer = PricerFunc(nil)
)
