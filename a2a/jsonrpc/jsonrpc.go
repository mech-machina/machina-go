// Package jsonrpc adapts A2A's literal JSON-RPC 2.0 binding (the A2A spec's §9 wire shape —
// {"jsonrpc":"2.0","method":...,"params":...,"id":...}) onto a2a.Client. Connect's own JSON
// protocol is NOT this envelope (plain request/response bodies at RPC-shaped URLs), so a caller
// that strictly requires JSON-RPC 2.0 — rather than "some JSON over HTTP is fine" — needs this
// adapter in front. Most callers should just use a2a.Client or a2a.Mount directly
// and skip this package entirely.
//
// Handler fronts an a2a.Client, not an a2a.Handler directly — deliberately: two A2A methods
// (SendStreamingMessage, SubscribeToTask) are server streams, and connect-go's
// *connect.ServerStream (the type a2a.Handler methods write to) has no exported constructor —
// there is no supported way to hand-build one over an arbitrary http.ResponseWriter. Going
// through the client's *connect.ServerStreamForClient side, which IS safe to drive standalone,
// sidesteps that entirely and has a bonus: one Handler can front a local service (point the
// Client at a loopback listener carrying the same a2a.Mount) or transparently proxy a remote
// agent — the JSON-RPC surface doesn't care which.
package jsonrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/mech-machina/machina-go/a2a"
	a2av1 "github.com/mech-machina/machina-go/a2a/gen/a2a/v1"
)

// envelope is the request/response shape A2A's JSON-RPC binding requires — id echoed verbatim,
// exactly one of params (request) / result+error (response) present.
type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Standard JSON-RPC 2.0 error codes (spec §5.1); -32000..-32099 is the "server error" band A2A
// method errors (mapped from connect codes) land in.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInternalError  = -32603
)

// method dispatches one JSON-RPC call against client: unmarshal env.Params into that RPC's
// request proto, invoke it, marshal the result (or stream it as SSE) back out. Each entry in
// the methods table below is one RPC's method value, written out longhand rather than through a
// shared helper — connect.Request[T]'s T is the bare message type (not a pointer), which
// doesn't satisfy a proto.Message type-parameter constraint, and threading two type parameters
// through just to dodge eleven short function bodies isn't worth the indirection.
type method func(ctx context.Context, client a2a.Client, w http.ResponseWriter, env envelope)

// methods maps A2A's JSON-RPC method names (A2A spec §9) to the matching Client RPC. Method
// names are fixed by the spec, not by any one consumer, so this table lives here once rather
// than being hand-rolled per component (the problem this whole package exists to solve).
var methods = map[string]method{
	"message/send": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.SendMessageRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.SendMessage(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
	"message/stream": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.SendMessageRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		stream, err := c.SendStreamingMessage(ctx, connect.NewRequest(req))
		writeStream(w, env.ID, stream, err)
	},
	"tasks/get": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.GetTaskRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.GetTask(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
	"tasks/list": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.ListTasksRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.ListTasks(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
	"tasks/cancel": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.CancelTaskRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.CancelTask(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
	"tasks/resubscribe": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.SubscribeToTaskRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		stream, err := c.SubscribeToTask(ctx, connect.NewRequest(req))
		writeStream(w, env.ID, stream, err)
	},
	"tasks/pushNotificationConfig/set": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.TaskPushNotificationConfig{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.CreateTaskPushNotificationConfig(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
	"tasks/pushNotificationConfig/get": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.GetTaskPushNotificationConfigRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.GetTaskPushNotificationConfig(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
	"tasks/pushNotificationConfig/list": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.ListTaskPushNotificationConfigsRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.ListTaskPushNotificationConfigs(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
	"tasks/pushNotificationConfig/delete": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.DeleteTaskPushNotificationConfigRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.DeleteTaskPushNotificationConfig(ctx, connect.NewRequest(req))
		var msg proto.Message = &emptypb.Empty{}
		if resp != nil {
			msg = resp.Msg
		}
		writeUnary(w, env.ID, msg, err)
	},
	"agent/getAuthenticatedExtendedCard": func(ctx context.Context, c a2a.Client, w http.ResponseWriter, env envelope) {
		req := &a2av1.GetExtendedAgentCardRequest{}
		if !decodeParams(w, env, req) {
			return
		}
		resp, err := c.GetExtendedAgentCard(ctx, connect.NewRequest(req))
		writeUnary(w, env.ID, unwrap(resp), err)
	},
}

// Handler serves A2A's JSON-RPC 2.0 binding at a single POST endpoint, translating each call
// into the matching client RPC against client and each RPC's result back into the JSON-RPC
// envelope. Mount it wherever the caller's Agent Card advertises a JSONRPC interface, alongside
// (not instead of) a2a.Mount's own path.
func Handler(client a2a.Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var env envelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeError(w, nil, codeParseError, "parse error")
			return
		}
		if env.JSONRPC != "2.0" {
			writeError(w, env.ID, codeInvalidRequest, `"jsonrpc" must be "2.0"`)
			return
		}
		m, ok := methods[env.Method]
		if !ok {
			writeError(w, env.ID, codeMethodNotFound, "method not found: "+env.Method)
			return
		}
		m(r.Context(), client, w, env)
	})
}

// unwrap returns resp.Msg, or nil if resp is nil (an errored call) — writeUnary only reaches
// the message when err is nil, but this keeps the call sites above err-check-free. T is the
// bare message type connect.Response wraps (Msg *T), so the pointer this returns is what
// actually implements proto.Message — T itself doesn't, hence no constraint on T here.
func unwrap[T any](resp *connect.Response[T]) *T {
	if resp == nil {
		return nil
	}
	return resp.Msg
}

func decodeParams(w http.ResponseWriter, env envelope, req proto.Message) bool {
	if len(env.Params) == 0 {
		return true
	}
	if err := protojson.Unmarshal(env.Params, req); err != nil {
		writeError(w, env.ID, codeInvalidRequest, "invalid params: "+err.Error())
		return false
	}
	return true
}

func writeUnary(w http.ResponseWriter, id json.RawMessage, msg proto.Message, err error) {
	if err != nil {
		writeConnectError(w, id, err)
		return
	}
	body, err := protojson.Marshal(msg)
	if err != nil {
		writeError(w, id, codeInternalError, "internal error: "+err.Error())
		return
	}
	writeEnvelope(w, envelope{JSONRPC: "2.0", ID: id, Result: body})
}

// writeStream adapts a server-streaming RPC as Server-Sent Events: each StreamResponse arrives
// as one `data: {...}\n\n` frame, JSON-RPC-enveloped the same as a unary result so a client
// reading the stream sees a consistent shape per event.
func writeStream(w http.ResponseWriter, id json.RawMessage, stream *connect.ServerStreamForClient[a2av1.StreamResponse], err error) {
	if err != nil {
		writeConnectError(w, id, err)
		return
	}
	defer stream.Close()

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	for stream.Receive() {
		body, err := protojson.Marshal(stream.Msg())
		if err != nil {
			return // connection is already committed to SSE; nothing left to report to
		}
		sendSSE(w, flusher, envelope{JSONRPC: "2.0", ID: id, Result: body})
	}
	if err := stream.Err(); err != nil && !errors.Is(err, context.Canceled) {
		sendSSE(w, flusher, envelope{JSONRPC: "2.0", ID: id, Error: connectErrorToRPC(err)})
	}
}

func sendSSE(w http.ResponseWriter, flusher http.Flusher, env envelope) {
	frame, err := json.Marshal(env)
	if err != nil {
		return
	}
	fmt.Fprintf(w, "data: %s\n\n", frame)
	if flusher != nil {
		flusher.Flush()
	}
}

func writeError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeEnvelope(w, envelope{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
}

func writeConnectError(w http.ResponseWriter, id json.RawMessage, err error) {
	writeEnvelope(w, envelope{JSONRPC: "2.0", ID: id, Error: connectErrorToRPC(err)})
}

func writeEnvelope(w http.ResponseWriter, env envelope) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(env)
}

// connectErrorToRPC maps a connect.Code (itself a mirror of gRPC status codes) onto the
// JSON-RPC "server error" band, per the correspondence connect-go already uses to translate the
// same code to gRPC status / Connect JSON error bodies — one mapping, same meaning on every
// transport this package's sibling a2a.Mount serves.
func connectErrorToRPC(err error) *rpcError {
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) {
		return &rpcError{Code: codeInternalError, Message: err.Error()}
	}
	code := -32000 - int(connectErr.Code()) // -32000 (Unknown=0) down through -32016 (Unauthenticated=16)
	return &rpcError{Code: code, Message: connectErr.Message()}
}
