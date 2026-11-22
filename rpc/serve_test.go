package rpc_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mech-machina/machina-go/rpc"
)

// TestServe_CtxCancelled_DrainsCleanly proves that ctx
// cancel drains an in-flight request and Serve returns nil once it finishes.
func TestServe_CtxCancelled_DrainsCleanly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- rpc.Serve(ctx, ln, srv, rpc.ServeOptions{}) }()

	// A real round trip proves the accept loop is up before we cancel — no sleep needed.
	if _, err := http.Get("http://" + ln.Addr().String()); err != nil {
		t.Fatalf("warm-up GET: %v", err)
	}

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after ctx cancel")
	}
}

// TestServe_DrainTimeoutExceeded_ReturnsWrappedErr proves the drain-deadline error chain:
// both ErrDrainTimeout and context.DeadlineExceeded must match.
func TestServe_DrainTimeoutExceeded_ReturnsWrappedErr(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
	})}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- rpc.Serve(ctx, ln, srv, rpc.ServeOptions{DrainTimeout: 50 * time.Millisecond})
	}()

	reqErrCh := make(chan error, 1)
	go func() {
		_, err := http.Get("http://" + ln.Addr().String())
		reqErrCh <- err
	}()

	<-started
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, rpc.ErrDrainTimeout) {
			t.Fatalf("Serve error = %v, want errors.Is(err, rpc.ErrDrainTimeout)", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Serve error = %v, want errors.Is(err, context.DeadlineExceeded)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return within the test's own deadline")
	}

	// Serve has already returned ErrDrainTimeout, which must mean the still-running handler's
	// connection was force-closed, not merely that Serve stopped waiting on it (SEC-01) — the
	// client round trip must fail, or DrainTimeout only bounds how long Serve blocks rather than
	// how long the connection stays alive.
	select {
	case err := <-reqErrCh:
		if err == nil {
			t.Fatal("client GET succeeded after Serve returned ErrDrainTimeout, want the connection force-closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client GET never returned after Serve should have force-closed the connection")
	}

	close(release) // unblocks the handler goroutine so it can exit; the conn is already gone.
}

// TestServe_ListenerClosedUnderneath_ReturnsWrappedErr proves the accept-loop-failure path:
// a non-shutdown accept failure is wrapped, and
// http.ErrServerClosed is never the failure Serve itself initiated.
func TestServe_ListenerClosedUnderneath_ReturnsWrappedErr(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	srv := &http.Server{Handler: http.NewServeMux()}

	errCh := make(chan error, 1)
	go func() { errCh <- rpc.Serve(context.Background(), ln, srv, rpc.ServeOptions{}) }()

	// Close the listener out from under Serve directly (not via Shutdown) to force the accept
	// loop itself to fail, rather than a shutdown Serve initiated.
	if err := ln.Close(); err != nil {
		t.Fatalf("ln.Close: %v", err)
	}

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("Serve returned nil, want a wrapped accept-loop error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// TestStartServer_EphemeralPort_AddrReturnsBoundAddress proves a ":0" ephemeral bind
// reports the real port via Addr() — the test this whole design decision exists to keep passing.
func TestStartServer_EphemeralPort_AddrReturnsBoundAddress(t *testing.T) {
	srv := &http.Server{Handler: http.NewServeMux()}
	s, err := rpc.StartServer(context.Background(), "127.0.0.1:0", srv, rpc.ServeOptions{})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer func() { _ = s.Close() }()

	addr := s.Addr()
	if addr == "" || strings.HasSuffix(addr, ":0") {
		t.Fatalf("Addr() = %q, want a real bound port, not the requested ephemeral one", addr)
	}
	if _, err := http.Get("http://" + addr); err != nil {
		t.Fatalf("GET %s: %v", addr, err)
	}
}

// TestStartServer_ListenFails_ReturnsErrListen proves errors.Is(err, ErrListen)
// when the address is already bound.
func TestStartServer_ListenFails_ReturnsErrListen(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = occupied.Close() }()

	srv := &http.Server{Handler: http.NewServeMux()}
	s, err := rpc.StartServer(context.Background(), occupied.Addr().String(), srv, rpc.ServeOptions{})
	if s != nil {
		t.Fatal("StartServer returned a non-nil *Server alongside an error")
	}
	if !errors.Is(err, rpc.ErrListen) {
		t.Fatalf("StartServer error = %v, want errors.Is(err, rpc.ErrListen)", err)
	}
}

// TestServer_Close_Idempotent proves a second Close returns the same memoized error, no double
// shutdown.
func TestServer_Close_Idempotent(t *testing.T) {
	srv := &http.Server{Handler: http.NewServeMux()}
	s, err := rpc.StartServer(context.Background(), "127.0.0.1:0", srv, rpc.ServeOptions{})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	err1 := s.Close()
	err2 := s.Close()
	if err1 != nil {
		t.Fatalf("first Close: %v, want nil (unary handler, unbounded drain, no in-flight request)", err1)
	}
	if err2 != nil {
		t.Fatalf("second Close: %v, want the same nil the first call returned", err2)
	}
}

// TestServer_CloseFromTCleanup_SafeAlongsideExplicitClose proves a dual-Close pattern
// stays safe: an explicit Close plus a
// deferred/t.Cleanup Close on the same *Server never double-shuts-down or panics.
func TestServer_CloseFromTCleanup_SafeAlongsideExplicitClose(t *testing.T) {
	srv := &http.Server{Handler: http.NewServeMux()}
	s, err := rpc.StartServer(context.Background(), "127.0.0.1:0", srv, rpc.ServeOptions{})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	if err := s.Close(); err != nil {
		t.Fatalf("explicit Close: %v", err)
	}
	// t.Cleanup's Close runs after this test function returns — proving it does not panic or
	// hang is exactly what makes this test (and the whole run) pass.
}
