package a2a

import (
	"connectrpc.com/connect"

	"github.com/mech-machina/machina-go/rpc"
)

// Authenticator, AuthenticatorFunc, NoopAuthenticator, and NewAuthInterceptor are now defined in
// package rpc — none of this is A2A-specific, so it lives where any non-agent service can depend
// on it without pulling in A2A's generated types. These aliases exist only for source
// compatibility with existing a2a callers; new code should import rpc directly. See rpc's package doc for the rationale.
type (
	Authenticator     = rpc.Authenticator
	AuthenticatorFunc = rpc.AuthenticatorFunc
)

// NoopAuthenticator admits every caller — see rpc.NoopAuthenticator.
var NoopAuthenticator = rpc.NoopAuthenticator

// NewAuthInterceptor builds a connect.Interceptor that runs auth before every unary and
// streaming RPC — see rpc.NewAuthInterceptor.
func NewAuthInterceptor(auth Authenticator) connect.Interceptor {
	return rpc.NewAuthInterceptor(auth)
}
