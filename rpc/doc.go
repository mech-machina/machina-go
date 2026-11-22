// Package rpc is reusable Connect-RPC plumbing for any service that serves or calls a
// Connect/gRPC API: caller authentication, listener lifecycle and request logging.
//
// It is built on connect-go, so a service handler mounted once answers gRPC, gRPC-Web,
// and Connect's own JSON/binary protocol on one mux, selected per-request off standard headers —
// no sidecar, no separate listener per transport, regardless of whose .proto is being served.
//
// # What lives here
//
//   - Authenticator, the pluggable inbound caller-auth seam (auth.go) — mechanism-agnostic
//     (wallet-sig, mTLS, bearer token, no-op), one interceptor shape that covers unary AND
//     streaming RPCs uniformly across every transport connect-go negotiates.
//   - Package authn: a concrete Authenticator built on Ed25519 delegation chains — wallet-sig
//     identity plus scoped, narrowing-only forwarding. Any service's Authenticator seam can
//     adopt it directly; nothing about it assumes a caller is an "agent".
//   - Serve and StartServer, the inbound listener lifecycle (serve.go) — one blocking,
//     context-driven primitive with a bounded drain, plus a thin handle (Addr, Close) for a
//     caller that starts a listener and stops it explicitly. Serve deliberately takes an
//     already-bound net.Listener rather than binding itself, so the caller can read back the
//     real port of a "host:0" ephemeral bind — the reason one primitive can serve both a
//     blocking composition root and a handle-holding test. Serve sets no handler timeouts of its own — the caller MUST set
//     srv.ReadHeaderTimeout on any network-facing srv, or a Slowloris connection that never
//     finishes sending headers has nothing to time it out (see cmd/demo for the pattern).
//   - NewLoggingInterceptor, one structured slog record per inbound RPC (logging.go) — procedure,
//     protocol, stream type, duration, and the connect code on failure; never bodies, never
//     header values, never key material. Takes LoggingOptions{Logger, Clock} rather than a bare
//     logger, matching ServeOptions' pattern and giving tests a clock seam. Mount it OUTERMOST,
//     before NewAuthInterceptor, so rejected calls are logged: connect.WithInterceptors makes the
//     first entry outermost, and an outer interceptor cannot read the context an inner one
//     derives — so logging outermost sees every rejection but no caller identity, which is the
//     trade deliberately taken (the handler logs identity alongside the work it did, via
//     authn.FromContext).
//
// # What this package deliberately does not know
//
// Any concrete service's .proto schema, RPC methods, or business logic. A consumer's generated
// connect-go handler (whatever NewXServiceHandler its own buf-generated package exports) is
// mounted directly on an *http.ServeMux with connect.WithInterceptors(rpc.NewAuthInterceptor(...))
// — this package has no Mount function of its own to wrap that call, because the call is already
// one line and every schema's generated constructor has its own signature. What it standardizes
// is everything AROUND that line: how auth plugs in, how identity propagates, how a rejected
// caller's error maps to the right wire shape on every transport.
//
// # The one logger in this module, and its boundary
//
// This module otherwise contains no logger at all, by rule: a library returns errors and lets the
// consumer decide. NewLoggingInterceptor is the single deliberate exception, and its boundary is exact: it exists
// *to* log, it takes a *slog.Logger explicitly from its caller, there is no package-level default
// and no nil fallback — a nil Logger is a documented precondition, the same programmer-error
// convention this package already applies to Serve/StartServer's nil srv/ln, not a new panic
// this package invents — and nothing else in this package logs anything. This is not the start
// of a general logging convention, nor a claim about any other module. Serve, StartServer, and every Authenticator path still return errors and log nothing.
//
// # Relationship to package a2a
//
// Package a2a (a sibling module) is a schema built on top of this
// package: it adds the A2A (Agent2Agent) protocol's generated types, its well-known agent-card
// discovery document, and a thin Mount helper specific to that one service. a2a.Authenticator,
// a2a.NoopAuthenticator, and a2a.NewAuthInterceptor are type aliases / thin wrappers onto this
// package's Authenticator and NewAuthInterceptor, kept for source compatibility with existing a2a
// callers — new code that isn't A2A-specific should depend on rpc directly rather than reaching
// through a2a's aliases.
package rpc
