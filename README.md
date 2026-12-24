# machina-go

Generic Go building blocks for services, mostly ones that serve or call Connect-RPC APIs. Three independent
modules, each with its own `go.mod` and version tags:

| Module | Import path | What it is |
|---|---|---|
| `rpc` | `github.com/mech-machina/machina-go/rpc` | Connect-RPC server plumbing: start/drain helpers, request logging, and a pluggable `Authenticator` interceptor. `rpc/authn` adds Ed25519 delegation-chain authentication: a caller proves its identity with a signed chain, and each hop can only narrow the granted scope. `rpc/callerauth` authenticates a caller by a signature over each request, optionally against a registry of an account's device keys. |
| `a2a` | `github.com/mech-machina/machina-go/a2a` | Client and server for the [A2A (Agent2Agent)](https://github.com/a2aproject/A2A) protocol over Connect-RPC, built on `rpc`, with an optional JSON-RPC 2.0 adapter. |
| `voice` | `github.com/mech-machina/machina-go/voice` | Caching HTTP relay for text-to-speech (Chatterbox or ElevenLabs), standard library only. |

```sh
go get github.com/mech-machina/machina-go/rpc@latest
go get github.com/mech-machina/machina-go/a2a@latest
go get github.com/mech-machina/machina-go/voice@latest
```

## voice

```go
relay, err := voice.New(voice.Config{
	Upstream:     voice.ElevenLabs{APIKey: key},
	CacheDir:     "/var/cache/voice",
	DefaultVoice: voiceID,
})
if err != nil {
	return err
}
mux.Handle("POST /v1/voice", requireAuth(relay.Handler()))
```

Each request may carry voice settings in `params` (`voice.ChatterboxParams` or
`voice.ElevenLabsParams`, matching the upstream; unknown fields get a 400):

```json
{"text": "Get out!", "voice": "Abigail.wav", "params": {"temperature": 0.9, "speed_factor": 1.1}}
```

To run it as a standalone service behind static API keys (environment variables are listed in
`voice/cmd/voiced/main.go`):

```sh
VOICE_API_KEYS=$KEY VOICE_PROVIDER=chatterbox VOICE_URL=http://localhost:8004 \
VOICE_CACHE_DIR=/var/cache/voice go run github.com/mech-machina/machina-go/voice/cmd/voiced@latest

curl -H "X-API-Key: $KEY" -d '{"text":"hello","voice":"Abigail.wav"}' localhost:8080/v1/voice -o out.wav
```

The handler does no authentication or rate limiting, and every cache miss may cost money at the
provider, so wrap it in your own middleware. The cache has no size limit or eviction.

Each package's design notes live in its doc comments (`rpc/doc.go`, `rpc/authn/doc.go`,
`a2a/doc.go`) and `a2a/README.md`. `rpc/cmd/demo` is a runnable example.

## Development

```sh
cd rpc && go build ./... && go vet ./... && go test ./...
cd a2a && go build ./... && go vet ./... && go test ./...
cd voice && go build ./... && go vet ./... && go test ./...
```

`a2a/go.mod` carries a `replace` for `rpc` so a checkout builds without network access; consumers
ignore it and use the tagged `rpc` version. To regenerate `a2a/gen` from the vendored proto:
`cd a2a/internal/proto && buf generate` (needs `buf`, `protoc-gen-go` and `protoc-gen-connect-go`).

## Licence

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
