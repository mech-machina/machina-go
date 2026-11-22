package rpc

import (
	"context"
	"errors"
	"net/http"

	"connectrpc.com/connect"
)

// Authenticator is the pluggable inbound caller-auth seam every Connect-RPC server needs and no
// two components implement the same way (wallet-sig, mTLS, bearer token, no-op). It sees only
// the transport-normalized request headers — connect.AnyRequest.Header() is a plain http.Header
// regardless of whether the caller spoke gRPC (metadata), gRPC-Web, or Connect JSON, so one
// Authenticator covers every transport a Connect handler serves.
//
// Authenticate returns the context the rest of the call proceeds with — almost always ctx
// unchanged, but an Authenticator that recovers a caller identity (see package authn) stashes it
// by returning a derived context a handler can read back, so the handler can both authorize
// against it and carry it forward on any onward call it makes. Return a *connect.Error
// (connect.NewError(connect.CodeUnauthenticated, ...)) to reject; connect-go translates it to
// the right wire shape (gRPC status, HTTP+JSON error body) for whichever protocol the caller
// used. Any other error is treated the same way.
type Authenticator interface {
	Authenticate(ctx context.Context, header http.Header) (context.Context, error)
}

// AuthenticatorFunc adapts a plain function to Authenticator.
type AuthenticatorFunc func(ctx context.Context, header http.Header) (context.Context, error)

func (f AuthenticatorFunc) Authenticate(ctx context.Context, header http.Header) (context.Context, error) {
	return f(ctx, header)
}

// NoopAuthenticator admits every caller — the safe MVP default for any service whose real
// caller-auth mechanism (wallet-sig / mTLS / token) isn't chosen yet. Swap it for a real
// Authenticator without touching how the service is mounted or any RPC implementation.
var NoopAuthenticator Authenticator = AuthenticatorFunc(func(ctx context.Context, _ http.Header) (context.Context, error) { return ctx, nil })

// NewAuthInterceptor builds a connect.Interceptor that runs auth before every unary AND
// streaming RPC (a plain connect.UnaryInterceptorFunc would silently skip server/client streams).
// Pass it to connect.WithInterceptors(...) when constructing a service's generated handler.
func NewAuthInterceptor(auth Authenticator) connect.Interceptor {
	return &authInterceptor{auth: auth}
}

type authInterceptor struct{ auth Authenticator }

func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		authCtx, err := i.auth.Authenticate(ctx, req.Header())
		if err != nil {
			return nil, asUnauthenticated(err)
		}
		return next(authCtx, req)
	}
}

func (i *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next // client-side auth is the caller's own header-setting, not this seam's job
}

func (i *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		authCtx, err := i.auth.Authenticate(ctx, conn.RequestHeader())
		if err != nil {
			return asUnauthenticated(err)
		}
		return next(authCtx, conn)
	}
}

// asUnauthenticated normalizes an Authenticator's error into a *connect.Error so it maps to the
// right wire shape on every transport, without stomping a code the Authenticator deliberately
// chose (connect.CodePermissionDenied for an authenticated-but-forbidden caller, say).
func asUnauthenticated(err error) error {
	var connectErr *connect.Error
	if errors.As(err, &connectErr) {
		return err
	}
	return connect.NewError(connect.CodeUnauthenticated, err)
}
