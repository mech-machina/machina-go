package rpc

import (
	"context"
	"log/slog"
	"time"

	"connectrpc.com/connect"
)

// LoggingOptions configures NewLoggingInterceptor. The zero value is invalid — Logger is
// required — same "options struct with a meaningful, documented zero value" pattern as
// ServeOptions, and the seam this package's own tests need: a pinned Clock lets tests assert
// duration_ms deterministically without sleeping.
type LoggingOptions struct {
	// Logger receives one record per inbound RPC. Required — a nil Logger is a programmer
	// error at wiring time (see NewLoggingInterceptor), not a runtime condition.
	Logger *slog.Logger

	// Clock returns the current time, for duration_ms. Nil means time.Now (the only production
	// value). Tests pin it to a fixed sequence to assert an exact duration without sleeping.
	Clock func() time.Time
}

// NewLoggingInterceptor returns the one structured-logging seam for inbound RPCs: exactly one
// slog record per call, emitted at the interceptor, never duplicated per handler method.
//
// Mount it OUTERMOST — first in connect.WithInterceptors(...), before NewAuthInterceptor — so a
// call rejected by auth is still logged. The ordering is load-bearing: connect.WithInterceptors
// makes the first entry outermost, and an outer interceptor cannot read the context an inner one
// derives, so logging outermost sees every rejection but no caller identity — the handler logs
// identity alongside the work it did, via authn.FromContext.
//
// opts.Logger must be non-nil. This package has no logger of its own and will not invent one: a
// nil-safe no-op default is exactly the wiring bug this seam exists to make impossible. A nil
// Logger is documented as a precondition and fails at the first log attempt — the same
// programmer-error convention Serve/StartServer apply to a nil srv/ln, not a distinct panic this
// package adds as new precedent.
func NewLoggingInterceptor(opts LoggingOptions) connect.Interceptor {
	return &loggingInterceptor{logger: opts.Logger, clock: opts.Clock}
}

// Compile-time proof loggingInterceptor satisfies connect.Interceptor in full.
var _ connect.Interceptor = (*loggingInterceptor)(nil)

// loggingInterceptor implements connect.Interceptor in full (not connect.UnaryInterceptorFunc,
// which silently skips streams — see auth.go's authInterceptor for the same reasoning in this
// package). WrapStreamingClient returns next unchanged: this is an inbound-server seam, logging
// the caller's own outbound calls is not its job.
type loggingInterceptor struct {
	logger *slog.Logger
	clock  func() time.Time
}

func (i *loggingInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		start := i.now()
		resp, err := next(ctx, req)
		i.log(ctx, req.Spec(), req.Peer(), i.now().Sub(start), err)
		return resp, err
	}
}

func (i *loggingInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *loggingInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		start := i.now()
		err := next(ctx, conn)
		// The record is emitted when the stream ends, so duration_ms is stream lifetime, not
		// time-to-first-byte.
		i.log(ctx, conn.Spec(), conn.Peer(), i.now().Sub(start), err)
		return err
	}
}

// now returns opts.Clock() if one was pinned, else time.Now — the only production value.
func (i *loggingInterceptor) now() time.Time {
	if i.clock != nil {
		return i.clock()
	}
	return time.Now()
}

// log emits exactly one record per RPC via LogAttrs so the request context (and anything a
// tracing handler reads from it) is carried. code is read from connect.CodeOf(err), never
// assumed — handlers may map errors onto many distinct codes, not just
// Unauthenticated.
func (i *loggingInterceptor) log(ctx context.Context, spec connect.Spec, peer connect.Peer, dur time.Duration, err error) {
	level := slog.LevelInfo
	attrs := []slog.Attr{
		slog.String("procedure", spec.Procedure),
		slog.String("protocol", peer.Protocol),
		slog.String("stream_type", spec.StreamType.String()),
		slog.Int64("duration_ms", dur.Milliseconds()),
	}
	if err != nil {
		level = slog.LevelWarn
		attrs = append(attrs, slog.String("code", connect.CodeOf(err).String()))
	}
	i.logger.LogAttrs(ctx, level, "rpc call", attrs...)
}
