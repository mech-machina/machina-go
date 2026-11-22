package rpc_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/mech-machina/machina-go/rpc"
)

// testProcedure is a made-up procedure path — NewLoggingInterceptor is schema-agnostic
// (rpc/doc.go: "does not know any concrete service's .proto schema"), so these tests build a
// bare connect.NewUnaryHandler directly against emptypb.Empty (already a transitive dependency
// via google.golang.org/protobuf) instead of generating a throwaway .proto for this package alone.
const testProcedure = "/rpc.test.v1.TestService/Echo"

// capturingHandler is the smallest possible slog.Handler — enough to capture every record's
// attributes for assertion, nothing else (conventions.md §8: hand-written fakes, no mocking
// framework).
type capturingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *capturingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *capturingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}

func (h *capturingHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *capturingHandler) WithGroup(_ string) slog.Handler      { return h }

// attr returns the value of key on the most recently captured record.
func (h *capturingHandler) attr(key string) (slog.Value, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.records) == 0 {
		return slog.Value{}, false
	}
	var found slog.Value
	ok := false
	h.records[len(h.records)-1].Attrs(func(a slog.Attr) bool {
		if a.Key == key {
			found, ok = a.Value, true
			return false
		}
		return true
	})
	return found, ok
}

// newEchoHandler builds a bare unary connect handler wrapping interceptor, wired exactly the way
// a real consumer's generated NewXServiceHandler would be.
func newEchoHandler(interceptor connect.Interceptor, callErr error) (string, http.Handler) {
	h := connect.NewUnaryHandler(
		testProcedure,
		func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			if callErr != nil {
				return nil, callErr
			}
			return connect.NewResponse(&emptypb.Empty{}), nil
		},
		connect.WithInterceptors(interceptor),
	)
	return testProcedure, h
}

// TestNewLoggingInterceptor_WrapUnary_LogsProcedureProtocolDurationCode proves §5.2's field
// table, with LoggingOptions.Clock pinned so duration_ms is asserted exactly, not just present.
func TestNewLoggingInterceptor_WrapUnary_LogsProcedureProtocolDurationCode(t *testing.T) {
	h := &capturingHandler{}
	logger := slog.New(h)

	tick := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		now := tick
		tick = tick.Add(25 * time.Millisecond) // first call = start, second = end: 25ms elapsed.
		return now
	}

	interceptor := rpc.NewLoggingInterceptor(rpc.LoggingOptions{Logger: logger, Clock: clock})
	_, handler := newEchoHandler(interceptor, connect.NewError(connect.CodePermissionDenied, errors.New("nope")))

	srv := httptest.NewServer(handler)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](http.DefaultClient, srv.URL+testProcedure)
	if _, err := client.CallUnary(context.Background(), connect.NewRequest(&emptypb.Empty{})); err == nil {
		t.Fatal("CallUnary returned nil error, want CodePermissionDenied")
	}

	if got, ok := h.attr("procedure"); !ok || got.String() != testProcedure {
		t.Fatalf("procedure = %v, ok=%v, want %q", got, ok, testProcedure)
	}
	if got, ok := h.attr("protocol"); !ok || got.String() != "connect" {
		t.Fatalf("protocol = %v, ok=%v, want %q", got, ok, "connect")
	}
	if got, ok := h.attr("stream_type"); !ok || got.String() != "unary" {
		t.Fatalf("stream_type = %v, ok=%v, want %q", got, ok, "unary")
	}
	if got, ok := h.attr("duration_ms"); !ok || got.Int64() != 25 {
		t.Fatalf("duration_ms = %v, ok=%v, want 25", got, ok)
	}
	if got, ok := h.attr("code"); !ok || got.String() != "permission_denied" {
		t.Fatalf("code = %v, ok=%v, want %q", got, ok, "permission_denied")
	}
}

// TestNewLoggingInterceptor_WrapStreamingClient_ReturnsNextUnchanged proves §5.1's explicit
// passthrough: this is an inbound-server seam, so the outbound client path is untouched.
func TestNewLoggingInterceptor_WrapStreamingClient_ReturnsNextUnchanged(t *testing.T) {
	interceptor := rpc.NewLoggingInterceptor(rpc.LoggingOptions{Logger: slog.New(&capturingHandler{})})

	var next connect.StreamingClientFunc = func(_ context.Context, _ connect.Spec) connect.StreamingClientConn {
		return nil
	}

	got := interceptor.WrapStreamingClient(next)
	if reflect.ValueOf(got).Pointer() != reflect.ValueOf(next).Pointer() {
		t.Fatal("WrapStreamingClient returned a different function than next")
	}
}

// TestNewLoggingInterceptor_NeverLogsHeaderOrBodyValues proves §5.2's "never logged" contract —
// a negative invariant, first-class per conventions.md's testing section.
func TestNewLoggingInterceptor_NeverLogsHeaderOrBodyValues(t *testing.T) {
	h := &capturingHandler{}
	interceptor := rpc.NewLoggingInterceptor(rpc.LoggingOptions{Logger: slog.New(h)})
	_, handler := newEchoHandler(interceptor, nil)

	srv := httptest.NewServer(handler)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](http.DefaultClient, srv.URL+testProcedure)
	req := connect.NewRequest(&emptypb.Empty{})
	req.Header().Set("Authorization", "Bearer super-secret-token")
	req.Header().Set("Machina-Auth-Chain", "chain-secret-value")

	if _, err := client.CallUnary(context.Background(), req); err != nil {
		t.Fatalf("CallUnary: %v", err)
	}

	if len(h.records) == 0 {
		t.Fatal("no record captured — nothing to assert the negative invariant against")
	}
	for _, r := range h.records {
		var rendered strings.Builder
		r.Attrs(func(a slog.Attr) bool {
			rendered.WriteString(a.Value.String())
			return true
		})
		if strings.Contains(rendered.String(), "super-secret-token") ||
			strings.Contains(rendered.String(), "chain-secret-value") {
			t.Fatalf("log record leaked a header value: %s", rendered.String())
		}
	}
}
