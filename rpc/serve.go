package rpc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// ErrListen reports that the listen address could not be bound — in use, malformed, or not
// permitted. Only StartServer returns it; Serve never binds.
var ErrListen = errors.New("rpc: listen failed")

// ErrDrainTimeout reports that in-flight requests did not finish within ServeOptions.DrainTimeout
// and their connections were cut. The server is stopped either way.
var ErrDrainTimeout = errors.New("rpc: drain deadline exceeded")

// ServeOptions configures Serve and StartServer. The zero value is valid and meaningful: no
// drain bound, which is exactly what calling
// Shutdown(context.Background()) does — so an existing caller migrates without changing behavior.
type ServeOptions struct {
	// DrainTimeout bounds how long shutdown waits for already-started handlers to return
	// after the serve context is cancelled. Zero means wait indefinitely (http.Server.Shutdown's
	// own default). A long-lived server stream will hit this bound rather than drain cleanly —
	// see Serve's doc comment.
	DrainTimeout time.Duration
}

// Serve runs srv on the already-bound listener ln until ctx is cancelled or the accept loop
// fails, then drains in-flight requests within opts.DrainTimeout and returns. A handler still
// running when DrainTimeout expires has its connection force-closed — DrainTimeout bounds
// connection lifetime, not just how long Serve blocks.
//
// Serve deliberately does NOT bind: the caller calls net.Listen, so the caller can read
// ln.Addr() synchronously — which is what makes a "host:0" ephemeral-port test possible at all
// (see StartServer). ctx cancellation is the only shutdown trigger;
// Serve installs no signal handler, so the composition root owns signal policy
// (signal.NotifyContext) and a test drives Serve with a plain cancellable context — no signals,
// no sleeps, deterministic.
//
// srv and ln must be non-nil. srv.Addr is ignored; ln already decided the bind. srv must not be
// reused after Serve returns — http.Server is not restartable once shut down.
//
// Not in scope of Serve: TLS, h2c, listener tuning, or handler timeouts. srv arrives already
// configured — deployment policy is the caller's. In particular, the caller MUST set
// srv.ReadHeaderTimeout on any network-facing srv: Serve supplies no default, and leaving it at
// zero admits a Slowloris connection that never finishes sending headers (see cmd/demo for the
// pattern to copy).
func Serve(ctx context.Context, ln net.Listener, srv *http.Server, opts ServeOptions) error {
	errCh := make(chan error, 1) // buffered cap 1: the goroutine below can never leak.
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("rpc: serve: %w", err)
		}
		return nil
	case <-ctx.Done():
	}

	// ctx is already cancelled here — derive the shutdown deadline from a decoupled base, or
	// Shutdown would return instantly and cut every in-flight request.
	base := context.WithoutCancel(ctx)
	shutdownCtx := base
	if opts.DrainTimeout > 0 {
		var cancel context.CancelFunc
		shutdownCtx, cancel = context.WithTimeout(base, opts.DrainTimeout)
		defer cancel()
	}

	if err := srv.Shutdown(shutdownCtx); err != nil {
		// Shutdown gave up waiting for in-flight handlers to finish — force-close every
		// connection it left open. Without this, DrainTimeout only bounds how long Serve
		// blocks, not how long a slow/stuck handler's connection actually stays alive
		// (SEC-01): Close() is the only thing that cuts an in-flight conn; Shutdown alone
		// does not once its own deadline expires.
		_ = srv.Close()
		return fmt.Errorf("%w: %w", ErrDrainTimeout, err)
	}
	return nil
}

// Server is a running listener started by StartServer. It holds no serving logic of its own —
// it is Serve on a goroutine, plus the bound address and an idempotent stop.
type Server struct {
	ln       net.Listener
	cancel   context.CancelFunc
	done     chan error
	once     sync.Once
	closeErr error
}

// StartServer binds addr, starts srv on it, and returns immediately with a handle. It is the
// non-blocking face of Serve, for a caller that starts a listener once and stops it explicitly
// (a test's t.Cleanup, a composition root that runs several surfaces) rather than blocking on it.
//
// Pass addr as "host:0" to bind an ephemeral port and read the real one back from Addr() — the
// reason this constructor exists rather than leaving callers to wrap Serve themselves.
//
// The server stops when ctx is cancelled or Close is called, whichever happens first. Pass
// context.Background() when Close is the only intended trigger.
func StartServer(ctx context.Context, addr string, srv *http.Server, opts ServeOptions) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrListen, addr, err)
	}

	serveCtx, cancel := context.WithCancel(ctx) // ctx is not stored — only cancel and done are.
	s := &Server{ln: ln, cancel: cancel, done: make(chan error, 1)}

	go func() { s.done <- Serve(serveCtx, ln, srv, opts) }()

	return s, nil
}

// Addr returns the address the listener actually bound — the real port when addr was "host:0".
// Valid the instant StartServer returns; never "".
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// Close stops the server and blocks until the drain finishes, returning what Serve returned.
// Idempotent: every call after the first returns the same error, so a deferred Close alongside
// an explicit one is safe.
func (s *Server) Close() error {
	s.once.Do(func() {
		s.cancel()
		s.closeErr = <-s.done
	})
	return s.closeErr
}
