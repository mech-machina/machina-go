package a2a

import (
	"net/http"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"

	a2av1 "github.com/mech-machina/machina-go/a2a/gen/a2a/v1"
	"github.com/mech-machina/machina-go/a2a/gen/a2a/v1/a2av1connect"
)

// Handler is the interface every A2A-serving component implements: one method per RPC in the
// A2A gRPC service. Embed a2av1connect.UnimplementedA2AServiceHandler to satisfy it without
// supporting every method on day one — unimplemented calls return connect.CodeUnimplemented.
type Handler = a2av1connect.A2AServiceHandler

// ServiceName is the fully-qualified A2A service name, exposed for callers that need it (grpc
// reflection registration, logging, routing rules) without reaching into the generated package.
const ServiceName = a2av1connect.A2AServiceName

// ServeOptions configures Mount.
type ServeOptions struct {
	// Interceptors applied to every RPC, in order. Build one from an Authenticator via
	// NewAuthInterceptor to enforce caller auth uniformly across every transport (gRPC,
	// gRPC-Web, Connect) — see auth.go.
	Interceptors []connect.Interceptor
	// AgentCard, if non-nil, is served as the public discovery document at
	// "/.well-known/agent-card.json" (A2A's well-known-URI convention) — plain HTTP+JSON, no
	// auth, no connect envelope. Callers needing the *authenticated* extended card still reach
	// it through the Handler's GetExtendedAgentCard RPC; this is the pre-auth summary every
	// A2A client probes first.
	AgentCard *a2av1.AgentCard
	// PaymentMiddleware, if non-nil, wraps the generated connect handler before it's registered
	// on mux — the seam for gating this A2A service behind an HTTP-level payment
	// scheme such as x402. It deliberately wraps the *http.Handler, not an Interceptor: a 402
	// challenge is a raw HTTP status connect-go's own error-code mapping has no slot for, and
	// gRPC/gRPC-Web callers never see HTTP status at all, so this can't be an Interceptor. AgentCard's discovery document is never wrapped: a caller has to
	// be able to fetch it for free to find out what paying would even buy them.
	PaymentMiddleware func(http.Handler) http.Handler
}

// Mount wires svc into mux at the A2A service's canonical path and, if opts.AgentCard is set,
// the well-known agent-card path alongside it. The returned mux answers gRPC, gRPC-Web, and
// Connect JSON/binary simultaneously for every RPC — protocol selection happens per-request off
// standard headers, never a separate listener or code path per transport (see package doc).
//
// Mux is deliberately *http.ServeMux, not an interface: every consumer already has one (or
// wraps h2c/TLS/interceptor-adjacent middleware around one), and Mount only ever needs Handle.
func Mount(mux *http.ServeMux, svc Handler, opts ServeOptions) {
	path, handler := a2av1connect.NewA2AServiceHandler(svc, connect.WithInterceptors(opts.Interceptors...))
	if opts.PaymentMiddleware != nil {
		handler = opts.PaymentMiddleware(handler)
	}
	mux.Handle(path, handler)

	if opts.AgentCard != nil {
		mux.Handle("/.well-known/agent-card.json", AgentCardHandler(opts.AgentCard))
	}
}

// AgentCardHandler serves card as the A2A well-known discovery document: protojson (not
// encoding/json — the proto field names and the wire JSON's camelCase mapping must match what
// every A2A client already expects) over a plain GET, no envelope, no auth. Mount uses this for
// opts.AgentCard; exposed directly for callers that want it on a path Mount doesn't own (a
// gateway fronting several agents' cards, for instance).
func AgentCardHandler(card *a2av1.AgentCard) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := protojson.Marshal(card)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}
