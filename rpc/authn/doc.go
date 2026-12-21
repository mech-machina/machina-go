// Package authn is a concrete implementation of the rpc.Authenticator seam based on wallet-sig
// style identity: callers are identified by Ed25519 keypairs, rather than OAuth/JWT/mTLS
// machinery. Nothing about it is A2A-specific — any service's Authenticator seam, not just an
// agent's, can adopt it directly.
//
// # The two requirements this exists to satisfy
//
//  1. An outside client authenticates itself: it signs an Assertion with its own Ed25519
//     private key and presents it on the call.
//  2. A component authenticates to another component, optionally carrying the original
//     client's auth forward: it either presents its own single-Assertion Chain (pure
//     component-to-component trust, client identity not carried), or extends the inbound
//     Chain it received with one more Assertion signed by its own key before calling onward —
//     the receiving component then sees BOTH the original client's signature and every
//     component that vouched for the call along the way.
//
// # Shape
//
// A Chain is an ordered list of Assertions: Chain[0] is the root (the original caller — an
// external client, or a component acting on its own behalf), Chain[i] for i>0 each sign over
// (their own claim, digest(Chain[i-1])) — a hash chain, not just a list, so a verifier can't
// reorder or splice assertions from different chains. VerifyChain walks it, checks every
// signature and every hash link, and hands back the full identity path: Chain[0].Issuer is
// "who this call is really on behalf of," the rest is the delegation path for audit/logging.
//
// # Two closed gaps: scope narrowing and content binding
//
// A first version of this package let any component Extend a chain toward any audience,
// unconstrained — a client's identity, once forwarded once, could end up presented anywhere any
// intermediary chose. Assertion.Scope closes that the way macaroons and biscuit tokens do:
// every later link's Scope must be a subset of its parent's (VerifyChain enforces this
// independent of Extend, so a hand-crafted Assertion can't cheat it), so an intermediary can
// narrow what it forwards but never broaden it. Extend(nil Scope) inherits the parent's Scope
// unchanged — the ergonomic "just pass it along" case — so nothing about the simple
// single-hop/no-restriction use case got more complicated.
//
// The other gap: an Assertion only ever proved WHO was calling, never WHAT they were calling
// with — an attacker able to swap the request body while leaving the auth header untouched
// would go undetected. Options.Body (on New/Extend) binds sha256(Body) into the Assertion as
// ContentDigest, RFC 9421-style; VerifyContentDigest re-hashes what the receiver actually got
// and compares. This only ever binds ONE hop's own payload — each link in a multi-hop chain
// makes its own onward call with its own body, so there is no single "the chain's payload."
//
// # Replay and idempotency binding (opt-in)
//
// A captured request replays until its assertion expires. Set TrustedAuthenticator.Replay to a
// ReplayCache (NewReplayCache) and the last link's (Issuer, Nonce) is admitted once: a second
// presentation returns ErrReplayed, which rpc.NewAuthInterceptor maps to Unauthenticated like
// any other rejection. Entries live until the assertion's ExpiresAt, so retention always covers
// the assertion's lifetime; memory is capped and a full cache fails closed (ErrReplayCacheFull).
// The cache is in-memory and per process: replicas need a shared store of their own. Callers
// that leave Replay nil are unchanged.
//
// A signer may also sign an idempotency key into Scope as "idem=<key>" (IdempotencyScopePrefix).
// Set TrustedAuthenticator.IdempotencyHeader to the header carrying the key and the request is
// refused (ErrIdempotencyMismatch) unless the header equals the signed entry; VerifyIdempotencyKey
// is the same check for callers that verify by hand. Without it a replayed assertion could be
// paired with a different key and slip past a handler's idempotency table.
//
// # What this deliberately still does not do
//
// No revocation, no replay protection unless asked for (see "Replay and idempotency binding"
// below; VerifyChain itself stays stateless), and no authorization
// decision — VerifyChain proves a chain is internally consistent, unexpired, and non-broadening,
// never whether the resulting identity is *allowed* to do what it's asking. That's the same
// split authentication seams conventionally make: mechanics here, policy at the call site. TrustedAuthenticator (authenticator.go)
// takes an Authorize callback for exactly that reason.
//
// Content binding also isn't wired automatically into TrustedAuthenticator: connect-go's
// interceptors see an already-decoded message (connect.AnyRequest.Any()), not the raw wire
// bytes an Assertion's ContentDigest was signed over, so a caller wanting this enforced on every
// call needs to re-derive comparable bytes itself (e.g. proto.Marshal with
// MarshalOptions{Deterministic: true}) and call VerifyContentDigest explicitly — see README.md.
package authn
