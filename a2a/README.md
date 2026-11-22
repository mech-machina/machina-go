# a2a

A client/server package for the A2A (Agent2Agent) protocol — one call protocol and one client
library for any service that calls or is called by another agent, rather than a bespoke wire
shape per service.

Built on [connect-go](https://connectrpc.com/docs/go/getting-started/): mounting `a2a.Handler`
answers gRPC, gRPC-Web, and Connect JSON/binary on one `net/http` mux, protocol selected
per-request off standard headers — no sidecar, no separate listener per transport.

## Layout

| Path | What |
|---|---|
| `gen/a2a/v1` | Generated proto types (`buf` + `protoc-gen-go`) from the upstream A2A gRPC service |
| `gen/a2a/v1/a2av1connect` | Generated connect-go client/handler interfaces |
| `server.go` | `Mount` — wires a `Handler` into an `*http.ServeMux`; `AgentCardHandler` for the well-known discovery doc |
| `client.go` | `NewClient` — the caller side |
| `auth.go` | Aliases onto `rpc`'s `Authenticator`/`NewAuthInterceptor` — kept for source compatibility, see below |
| `jsonrpc/` | Optional adapter for A2A's literal JSON-RPC 2.0 binding, for callers that need strict conformance |
| `internal/proto` | Vendored `.proto` + buf config used to regenerate `gen/` |

## Schema-agnostic pieces live in `rpc`

The `Authenticator` seam, `NoopAuthenticator`, `NewAuthInterceptor`, and the `authn` Ed25519
delegation-chain implementation live in the sibling [`rpc`](../rpc) module — none of it is
A2A-specific, and non-agent services need the same Connect-RPC mounting/auth discipline without
pulling in A2A's generated types. This package still exports `Authenticator`, `NoopAuthenticator`, and
`NewAuthInterceptor` as aliases for existing callers, but new code — including anything in this
package — should import `rpc` directly. `rpc`'s doc.go is the canonical description
of the shared mechanics; this README below covers only what's genuinely A2A-specific.

## Server: implement `a2a.Handler`, mount it

```go
type myAgent struct {
    a2av1connect.UnimplementedA2AServiceHandler // unimplemented RPCs return CodeUnimplemented
}

func (myAgent) SendMessage(ctx context.Context, req *connect.Request[a2av1.SendMessageRequest]) (*connect.Response[a2av1.SendMessageResponse], error) {
    // ... route to your task manager
}

mux := http.NewServeMux()
a2a.Mount(mux, myAgent{}, a2a.ServeOptions{
    Interceptors: []connect.Interceptor{a2a.NewAuthInterceptor(myAuthenticator)},
    AgentCard:    myAgentCard, // served at /.well-known/agent-card.json
})
http.ListenAndServe(":8443", mux)
```

Nothing in this package assumes a particular `Handler` or `Authenticator` implementation.

## Auth: `rpc/authn`'s Ed25519 delegation chains

`Authenticator` is mechanism-agnostic by design; `rpc/authn` is a concrete implementation —
wallet-sig style Ed25519 identity, so no OAuth/JWT/mTLS machinery is needed to authenticate A2A calls.

An external client signs a root `Assertion` with its own key:

```go
root, _ := authn.New(clientPriv, "trusted-relay-pool", time.Minute, authn.Options{
    Scope: []string{"svc:query"}, // optional — nil means unrestricted
})
authn.Attach(header, authn.Chain{root}) // -> outbound call
```

A component receiving that call verifies it via `TrustedAuthenticator` (an `rpc.Authenticator`),
then — if it needs to call onward while carrying the original caller's identity — extends the
same chain with one more link signed by its own key:

```go
mux := http.NewServeMux()
a2a.Mount(mux, handler, a2a.ServeOptions{
    Interceptors: []connect.Interceptor{a2a.NewAuthInterceptor(&authn.TrustedAuthenticator{
        Audience:  "component-a",
        Authorize: myPolicy, // optional: decide whether id.Root/id.Path is actually allowed
    })},
})

// ... inside a Handler method, forwarding to another component:
_, inboundChain, _ := authn.FromContext(ctx)
outbound, _ := authn.Extend(inboundChain, myPriv, "component-b", time.Minute, authn.Options{})
authn.Attach(outboundHeader, outbound)
```

The receiving component (`component-b`) recovers BOTH the original client's identity
(`Identity.Root`) and the full vouching path (`Identity.Path`) — each link is hash-chained to
the one before it, so a chain can't be spliced from parts of two different calls. `VerifyChain`
only proves the chain is internally consistent, unexpired, and non-broadening; whether
`Identity.Root` is actually *allowed* to do what it's asking is `Authorize`'s job, not this
package's.

**Scoped, narrowing-only delegation.** `Options.Scope`, macaroon/biscuit-style: once a chain
sets a Scope, every later link's Scope must be a subset of its parent's — `Extend` refuses to
build a broadening link, and `VerifyChain` re-derives the check independently so a hand-crafted
Assertion can't skip it. `Extend(..., authn.Options{})` (nil Scope) inherits the parent's Scope
unchanged. This is what stops an intermediary from forwarding a client's identity to an
arbitrary downstream audience with full authority it was never actually granted.

**Content binding.** `Options.Body` signs `sha256(Body)` into the Assertion as `ContentDigest`
(RFC 9421-style); the receiving side calls `authn.VerifyContentDigest(link, actualBody)` to
confirm the payload wasn't swapped after the auth header was attached. Not wired automatically
into `TrustedAuthenticator` — connect-go's interceptors see an already-decoded message, not the
raw bytes an Assertion was signed over, so a caller wanting this enforced needs to re-derive
comparable bytes itself (e.g. `proto.Marshal` with `Deterministic: true`) and call it explicitly.

See `authn/doc.go` for what's deliberately still left as an open seam (revocation, replay-cache,
authorization policy).

## Client: call another agent

```go
client := a2a.NewClient(http.DefaultClient, agentCard.PreferredInterface().URL)
resp, err := client.SendMessage(ctx, connect.NewRequest(&a2av1.SendMessageRequest{
    Message: &a2av1.Message{ /* ... */ },
}))
```

Pass `connect.WithGRPC()` / `connect.WithGRPCWeb()` in `opts` to pin a transport; the default is
Connect's own JSON protocol, which every `a2a.Mount`-served target answers without extra wiring.

## Optional: literal JSON-RPC 2.0

Most callers should stop above. If a caller strictly requires A2A's §9 JSON-RPC 2.0
envelope rather than "some JSON over HTTP is fine":

```go
mux.Handle("/jsonrpc", jsonrpc.Handler(client)) // client can point at a loopback carrying the
                                                 // same a2a.Mount, or at a remote agent
```

`jsonrpc.Handler` fronts a `Client`, not a `Handler`, directly — connect-go's `*connect.ServerStream`
(what `Handler`'s two streaming RPCs write to) has no exported constructor, so there's no
supported way to hand-build one over an arbitrary `http.ResponseWriter`. Going through the
client's `*connect.ServerStreamForClient` side sidesteps that and means the same adapter can
front a local service or transparently proxy a remote one.

## Regenerating `gen/`

Needed only when upstream A2A's proto changes (github.com/a2aproject/A2A,
`specification/a2a.proto`) or you're re-vendoring it.

```bash
go install github.com/bufbuild/buf/cmd/buf@latest
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install connectrpc.com/connect/cmd/protoc-gen-connect-go@latest

# re-vendor the spec (adjust go_package back to this module's path afterward — see the option
# near the top of internal/proto/a2a/v1/a2a.proto)
curl -sL https://raw.githubusercontent.com/a2aproject/A2A/main/specification/a2a.proto \
    -o internal/proto/a2a/v1/a2a.proto

cd internal/proto && buf dep update && buf generate
```

`buf.yaml` depends on `buf.build/googleapis/googleapis` (for the `google.api.*` annotations
`a2a.proto` imports) rather than vendoring those files locally — vendoring our own copies would
register a second `google/api/annotations.proto` in the global proto registry and panic at
runtime the moment any binary also pulls in the canonical `google.golang.org/genproto` package,
which most gRPC-adjacent libraries do transitively.

The vendored proto's package is `lf.a2a.v1`, not `a2a.v1` — that's what upstream currently ships
on `main` (reads like a leftover internal codename). The service path
(`/lf.a2a.v1.A2AService/...`) and generated Go names follow from whatever upstream has at
vendor-time; nothing else in this package hardcodes it.
