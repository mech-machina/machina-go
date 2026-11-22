// Package a2a is a reusable client/server facility for the A2A (Agent2Agent) protocol, for any
// service that calls or is called by another agent. It serves and calls A2A over connect-go, and
// nothing about it is specific to any one agent implementation.
//
// # What connect-go gives for free
//
// gen/a2a/v1 and gen/a2a/v1/a2av1connect are generated (via buf, see internal/proto) from the
// upstream A2A gRPC service definition (github.com/a2aproject/A2A, specification/a2a.proto,
// vendored under internal/proto). connect-go compiles that into a handler that answers gRPC,
// gRPC-Web, and Connect's own JSON/binary protocol on ONE mux, selected per-request by
// Content-Type/Connect-Protocol-Version — no sidecar, no separate server per transport. See
// Serve below.
//
// # What it does not give for free
//
// A2A's JSON-RPC 2.0 binding (§9 of the A2A spec) uses a specific envelope
// (`{"jsonrpc":"2.0","method":...,"params":...,"id":...}`) that differs from Connect's own JSON
// wire shape. Package a2a/jsonrpc adapts one to the other for callers that need literal
// JSON-RPC 2.0 conformance rather than "HTTP+JSON is close enough." Most callers
// can skip it and talk Connect's native JSON or gRPC directly.
//
// # What this package deliberately does not know
//
// Any concrete Agent's capabilities, task-execution logic, storage, or auth policy. Consumers
// implement a2av1connect.A2AServiceHandler themselves and
// hand it to Serve; auth is a pluggable Authenticator (see auth.go) with a no-op default.
//
// # Relationship to package rpc
//
// The Authenticator interface, NoopAuthenticator, and NewAuthInterceptor are defined in
// the sibling rpc module — none of it is A2A-specific, and non-agent services need the same
// mounting/auth discipline without depending on A2A's generated types. This package aliases rpc's types for
// source compatibility and adds only what genuinely is A2A-specific: the generated A2A service
// types, the well-known agent-card discovery document, and Mount as a thin wrapper around
// connect-go's generated NewA2AServiceHandler. See rpc's package doc for the full rationale.
//
// # Provenance note
//
// The vendored proto's package is `lf.a2a.v1` (not `a2a.v1`) — that is what upstream
// github.com/a2aproject/A2A currently ships on main; it reads like a leftover internal
// codename, not a deliberate naming choice by this repo. If upstream renames it, re-vendor via
// internal/proto's regeneration script (internal/proto/buf.gen.yaml) and everything downstream
// (service path, generated Go names) shifts automatically — no other file in this package
// hardcodes the string "lf".
package a2a
