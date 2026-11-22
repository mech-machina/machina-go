package a2a

import (
	"connectrpc.com/connect"

	"github.com/mech-machina/machina-go/a2a/gen/a2a/v1/a2av1connect"
)

// Client is the caller side of the A2A service: every RPC a component can invoke against
// another agent, whatever transport connect-go negotiates underneath.
type Client = a2av1connect.A2AServiceClient

// NewClient builds a Client against baseURL (e.g. an Agent Card's advertised interface URL).
// httpClient is deliberately connect.HTTPClient (satisfied by *http.Client) rather than a
// concrete type, so callers can plug in their own transport — mTLS, a connection-pooled
// client, a test double — the same way they would for any other connect-go client. Pass
// connect.WithGRPC() / connect.WithGRPCWeb() in opts to pin a transport instead of Connect's
// default JSON protocol; leave opts empty to speak Connect JSON, which every target in this
// package's scope answers without extra server-side wiring.
func NewClient(httpClient connect.HTTPClient, baseURL string, opts ...connect.ClientOption) Client {
	return a2av1connect.NewA2AServiceClient(httpClient, baseURL, opts...)
}
