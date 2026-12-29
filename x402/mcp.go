package x402

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
)

// This file is x402's answer to "how does this compose with an MCP server" — evaluated directly
// against the one concrete precedent found in research (mark3labs/x402-go's mcp/server package,
// which wraps individual tool registration via AddPayableTool rather than generic HTTP
// middleware). That approach only works if you're willing to depend on a specific Go MCP SDK's
// registration API; this package deliberately doesn't (see doc.go's "what this package
// deliberately does not do"), so RequireToolPayment takes the SDK-agnostic route instead: it
// wraps whatever http.Handler an MCP server's HTTP-based transport already exposes — both the
// official modelcontextprotocol/go-sdk's StreamableServerTransport/SSEServerTransport and
// mark3labs/mcp-go's StreamableHTTPServer/SSE server ultimately terminate in a plain
// http.Handler, so this works against either without importing either.
//
// # Why per-tool pricing needs the request body, not the URL
//
// Every MCP tool call — tools/list, tools/call for tool A, tools/call for tool B — arrives as a
// JSON-RPC 2.0 envelope POSTed to the SAME HTTP path. RequirePayment's plain r.URL.Path-based
// ResourceID default (see middleware.go) is meaningless here: it would price and resource-bind
// every tool identically. RequireToolPayment instead peeks into the JSON-RPC body to read
// method and, for a tools/call, params.name — pricing and resource-binding per TOOL NAME instead
// of per PATH — and restores the body afterward so the wrapped MCP handler still sees it intact.
//
// # Why only tools/call is gated
//
// initialize, tools/list, ping, and any other JSON-RPC method pass through untouched, no payment
// check at all — matching the same principle a2a.ServeOptions.PaymentMiddleware follows for the
// agent-card discovery document (see a2a/server.go): a caller has to be able to discover what's
// on offer, and what it costs, before paying for any of it. Gating tools/list would make an x402
// client unable to even learn what PaymentRequirements to satisfy.
//
// # Scope this does not cover
//
// This only works over an HTTP-based MCP transport (streamable-HTTP or SSE) — stdio has no
// header channel for a payment proof to travel on, the same limitation doc.go describes for
// connect-go's gRPC/gRPC-Web transports. It also assumes one JSON-RPC call per HTTP POST
// (streamable-HTTP's per-request mode); a client that batches multiple JSON-RPC calls into one
// POST, or multiplexes calls over one long-lived SSE stream, needs a different resource-binding
// strategy than "one HTTP request, one 402" — not implemented here.

// ToolPricer prices one named tool — the per-tool analog of Pricer, keyed by MCP tool name
// instead of by request.
type ToolPricer interface {
	PriceTool(toolName string, arguments json.RawMessage) (PaymentRequirements, error)
}

// ToolPricerFunc adapts a plain function to ToolPricer.
type ToolPricerFunc func(toolName string, arguments json.RawMessage) (PaymentRequirements, error)

func (f ToolPricerFunc) PriceTool(name string, args json.RawMessage) (PaymentRequirements, error) {
	return f(name, args)
}

// StaticToolPrices charges a fixed price per tool name, looked up from a map — the common case
// (a handful of tools, each with its own flat rate) without needing a full ToolPricer
// implementation for it.
type StaticToolPrices map[string]PaymentRequirements

func (m StaticToolPrices) PriceTool(name string, _ json.RawMessage) (PaymentRequirements, error) {
	return m[name], nil // zero-value PaymentRequirements for an unpriced tool means "free" — see RequireToolPayment
}

var (
	_ ToolPricer = ToolPricerFunc(nil)
	_ ToolPricer = StaticToolPrices(nil)
)

type jsonRPCEnvelope struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// RequireToolPayment wraps an MCP server's HTTP handler so that only its tools/call requests are
// gated by x402 payment, priced and resource-bound per tool name — see the file doc above for
// the full rationale. A tool StaticToolPrices doesn't mention (or a ToolPricer that returns a
// zero-value PaymentRequirements, i.e. an empty PayTo) is treated as free and passed through
// without a payment check, so a server can mix free and payable tools on one mounted endpoint —
// the MCP-level analog of a2a's free discovery document alongside its paid RPCs.
func RequireToolPayment(next http.Handler, facilitator Facilitator, pricer ToolPricer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "x402: reading request body: "+err.Error())
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body)) // restore for the wrapped handler / any gate below

		var env jsonRPCEnvelope
		if err := json.Unmarshal(body, &env); err != nil || env.Method != "tools/call" {
			// Not a tools/call (or not JSON-RPC at all, e.g. an SSE GET) — free pass. See file
			// doc's "why only tools/call is gated".
			next.ServeHTTP(w, r)
			return
		}

		var call toolCallParams
		if err := json.Unmarshal(env.Params, &call); err != nil {
			writeError(w, http.StatusBadRequest, "x402: decoding tools/call params: "+err.Error())
			return
		}

		reqs, err := pricer.PriceTool(call.Name, call.Arguments)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if reqs.PayTo == "" {
			// Zero-value requirements: this tool isn't priced. Free pass.
			next.ServeHTTP(w, r)
			return
		}
		if reqs.Resource == "" {
			reqs.Resource = call.Name
		}

		gated := RequirePayment(next, Options{
			Pricer:      StaticPricer(reqs),
			Facilitator: facilitator,
			ResourceID:  func(*http.Request) string { return call.Name },
		})
		gated.ServeHTTP(w, r)
	})
}
