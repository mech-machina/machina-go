// Package x402 is the resource-server (paywall) side of the x402 HTTP payment protocol
// (github.com/x402-foundation/x402) for Machina components that charge for a call — Conduit's
// MCP tools most immediately, but any component's HTTP-reachable endpoint that wants to charge
// external callers per request (round 2026-09-11, spawned from research/mcp-development and
// crypto-product-research/canopy-ai-gateway, at Eric Nielson's direction: "all machina services
// need to support x402 where appropriate").
//
// # Why this is not an rpc.Authenticator
//
// rpc.Authenticator (packages/go/rpc) answers "who is calling" via a connect.Interceptor that
// runs AFTER connect-go has already decoded the request into an RPC message. x402 answers a
// different question — "has THIS call been paid for" — and its wire contract is a literal HTTP
// status: a resource server that hasn't been paid returns a real 402, not an RPC-shaped error.
// connect-go's error-code-to-HTTP-status mapping has no slot for 402, and gRPC/gRPC-Web callers
// never see HTTP status at all (always 200 OK, status carried in trailers/body) — so payment
// gating cannot be expressed as a connect.Interceptor on any transport. It has to run as plain
// net/http middleware, OUTSIDE connect-go's protocol negotiation, wrapping the http.Handler a
// service would otherwise register directly (see RequirePayment).
//
// This also means an x402-gated route is only reachable over a transport that actually carries
// HTTP status — Connect's own JSON/binary protocol, or a plain REST-ish HTTP endpoint such as an
// MCP tool-call route — never gRPC or gRPC-Web. A component that needs to charge a gRPC caller
// needs a different mechanism entirely (e.g. a payment claim folded into the existing
// rpc/authn delegation chain and checked in authn.TrustedAuthenticator.Authorize); this package
// does not attempt that, and mixing the two into one "payment" story is a real design question
// left open, not an oversight.
//
// # Spec version
//
// x402-foundation/x402 currently carries two incompatible header sets side by side in the same
// repo: v1 (X-PAYMENT / X-PAYMENT-RESPONSE — what most third-party tooling and Coinbase's own
// docs describe as of this writing) and v2 (PAYMENT-REQUIRED / PAYMENT-SIGNATURE /
// PAYMENT-RESPONSE, CAIP-2 network IDs). This package speaks v1 only, deliberately — picking one
// explicitly beats silently accepting either and mismatching a caller's actual spec version.
// Migrating to v2, or supporting both, is real future work, not something this package hides;
// see the x402-protocol-mechanics research notes (crypto-product-research/canopy-ai-gateway) for
// the open question this leaves.
//
// # Resource binding
//
// Independent security research (see the same notes, x402-security) found that x402's
// protocol-level replay protection — EIP-3009's nonce plus its validity window — does not by
// itself bind a payment authorization to the specific request/resource it was meant to pay for.
// That gap is the root cause of a documented "preemption" attack: an attacker burns the payer's
// nonce before the legitimate facilitator settles it, so the payer pays and the resource server
// never sees a valid settlement. RequirePayment closes this at the resource-server boundary by
// requiring the Resource field the payload was verified against to match the request the caller
// is actually making (see Options.ResourceID) — a Verifier or Facilitator that skips this check
// is reintroducing that gap, not just leaving it unaddressed.
//
// # Self-hosted facilitation, pricing, and MCP (round 2026-09-11)
//
// Four things were originally scoped out and have since been built in, at Eric Nielson's
// direction ("do all of these"):
//
//   - Self-hosted facilitation: LocalFacilitator dispatches to a Scheme registered per
//     (scheme, network) pair in a Registry — CanopyExactScheme (Ed25519, reusing the platform's
//     existing key model, verifiable with zero chain access) and EVMExactScheme (EIP-3009/
//     EIP-712, for interop with the wider x402 ecosystem) are both provided. HTTPFacilitator
//     (calling a hosted facilitator) still exists alongside this for networks a component has no
//     Ledger for — the two compose per network, they don't replace each other.
//   - v2 spec support: version.go negotiates v1 (X-Payment) vs v2 (Payment-Signature) per
//     request from whichever header the caller actually presents, rather than this package
//     picking one. Scope note: only the header-level difference is modeled — v2's field-level
//     additions (ResourceInfo, the extensions framework) are not, pending confirming their exact
//     JSON schema directly against the spec file rather than research-derived summaries.
//   - Pricing beyond a static per-route price: Pricer replaces the old bare
//     `func(r) PaymentRequirements`; MeteredPricer prices by a caller-supplied unit count
//     (request size, tokens, tool-specific units) instead of one flat rate.
//   - MCP wiring: RequireToolPayment (mcp.go) gates an MCP server's tools/call requests
//     specifically — priced and resource-bound per TOOL NAME (read from the JSON-RPC body, since
//     every MCP tool shares one HTTP path) rather than per URL path, while tools/list and other
//     discovery methods stay free. Evaluated directly against mark3labs/x402-go's mcp/server
//     package (the one concrete precedent found in research) and deliberately took the
//     SDK-agnostic http.Handler-wrapping route instead of that package's per-tool-registration
//     approach, consistent with this package not depending on either Go MCP SDK.
//
// # What's still genuinely not done
//
// No real canopy-core Ledger implementation — Ledger is an interface; wiring it to actual
// transaction submission belongs wherever canopy-core's client lives, not here. Neither Scheme's
// Verify rules out replay on its own (SeenNonce/NonceUsed are opt-in hooks, not a run nonce
// store — the same stance rpc/authn's doc.go takes) — a caller needs its own store or a Ledger
// that enforces one-time-use on-chain. And RequireToolPayment's one-JSON-RPC-call-per-HTTP-POST
// assumption doesn't cover a client that batches calls or multiplexes over one SSE stream (see
// mcp.go's file doc for the exact boundary).
//
// Identity is still untouched by any of this: a paid caller may be anonymous to
// rpc.Authenticator, and an authenticated caller may still owe payment — the two seams compose
// (payment middleware outside, auth interceptor inside a connect-go handler) but neither implies
// the other.
package x402
