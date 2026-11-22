// Command demo illustrates wiring rpc.Serve/StartServer and rpc.NewLoggingInterceptor together —
// not a runnable service, a compile-time proof of the intended call shape. Method bodies underneath
// are still panic("not implemented"), so running past the first real call is expected to panic;
// that is fine — the bar here is that the wiring compiles and reads the way a real consumer's
// composition root would write it.
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"connectrpc.com/connect"

	"github.com/mech-machina/machina-go/rpc"
	"github.com/mech-machina/machina-go/rpc/authn"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	// --- Blocking, ctx-driven shape (typical composition root) ---
	auth := &authn.TrustedAuthenticator{Audience: "demo"}

	mux := http.NewServeMux()
	handler := connect.WithInterceptors(
		rpc.NewLoggingInterceptor(rpc.LoggingOptions{Logger: logger}),
		rpc.NewAuthInterceptor(auth),
	)
	_ = handler // a real caller passes this into its generated NewXServiceHandler(...)

	// ReadHeaderTimeout guards against Slowloris-style connections that never finish sending
	// headers — every real http.Server this package's callers stand up should set one; a demo
	// that skips it would be copied as the template. Serve itself sets no timeouts of its own
	// (see its doc comment) — that policy is the caller's, and this is the caller doing it.
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		logger.Error("demo: listen", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	if err := rpc.Serve(ctx, ln, srv, rpc.ServeOptions{DrainTimeout: 15 * time.Second}); err != nil {
		logger.Error("demo: serve", "err", err)
	}

	// --- Non-blocking handle shape (tests, embedded servers) ---
	handle, err := rpc.StartServer(context.Background(), "127.0.0.1:0", &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}, rpc.ServeOptions{})
	if err != nil {
		logger.Error("demo: start", "err", err)
		os.Exit(1)
	}
	defer func() { _ = handle.Close() }()
	logger.Info("demo: started", "addr", handle.Addr())
}
