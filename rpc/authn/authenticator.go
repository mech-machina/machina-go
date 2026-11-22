package authn

import (
	"context"
	"net/http"
	"time"

	"github.com/mech-machina/machina-go/rpc"
)

// TrustedAuthenticator adapts VerifyChain into an rpc.Authenticator: reads the Chain off the
// inbound header, verifies it against Audience and time.Now, then — unless the caller supplied
// an Authorize callback — admits any structurally valid chain. Authorize is where actual policy
// lives ("is this Root pubkey a known client," "is this Path's second link one of our trusted
// components"); VerifyChain only proves the chain is internally consistent, not that anyone
// should act on it (see doc.go).
//
// On success it stashes the verified Identity and Chain in the request context via WithIdentity
// — a Handler reads them back with FromContext to authorize business logic and to Extend the
// Chain before making its own onward call, carrying the original caller forward.
type TrustedAuthenticator struct {
	// Audience is this component's own identity — VerifyChain rejects a chain whose last link
	// wasn't addressed to it, so a credential meant for one component can't be replayed at another.
	Audience string

	// Authorize, if non-nil, runs after a chain verifies structurally and decides whether to
	// actually admit the call. Return an error (ideally a *connect.Error) to reject.
	Authorize func(ctx context.Context, id *Identity) error

	// Clock lets tests pin time.Now; nil uses the real clock.
	Clock func() time.Time
}

var _ rpc.Authenticator = (*TrustedAuthenticator)(nil)

func (t *TrustedAuthenticator) Authenticate(ctx context.Context, header http.Header) (context.Context, error) {
	chain, err := ChainFromHeader(header)
	if err != nil {
		return ctx, err
	}
	if len(chain) == 0 {
		return ctx, ErrEmptyChain
	}

	now := time.Now()
	if t.Clock != nil {
		now = t.Clock()
	}
	id, err := VerifyChain(chain, t.Audience, now)
	if err != nil {
		return ctx, err
	}
	if t.Authorize != nil {
		if err := t.Authorize(ctx, id); err != nil {
			return ctx, err
		}
	}
	return WithIdentity(ctx, id, chain), nil
}
