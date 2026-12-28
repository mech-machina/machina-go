# machina-go

Generic Go building blocks for services, mostly ones that serve or call Connect-RPC APIs. Two independent
modules, each with its own `go.mod` and version tags:

| Module | Import path | What it is |
|---|---|---|
| `rpc` | `github.com/mech-machina/machina-go/rpc` | Connect-RPC server plumbing: start/drain helpers, request logging, and a pluggable `Authenticator` interceptor. `rpc/authn` adds Ed25519 delegation-chain authentication: a caller proves its identity with a signed chain, and each hop can only narrow the granted scope. `rpc/callerauth` authenticates a caller by a signature over each request, optionally against a registry of an account's device keys. |
| `a2a` | `github.com/mech-machina/machina-go/a2a` | Client and server for the [A2A (Agent2Agent)](https://github.com/a2aproject/A2A) protocol over Connect-RPC, built on `rpc`, with an optional JSON-RPC 2.0 adapter. |

```sh
go get github.com/mech-machina/machina-go/rpc@latest
go get github.com/mech-machina/machina-go/a2a@latest
```

The text-to-speech relay that used to be the `voice` module here is now its own repository, `voiced`.

Each package's design notes live in its doc comments (`rpc/doc.go`, `rpc/authn/doc.go`,
`a2a/doc.go`) and `a2a/README.md`. `rpc/cmd/demo` is a runnable example.

## Development

```sh
cd rpc && go build ./... && go vet ./... && go test ./...
cd a2a && go build ./... && go vet ./... && go test ./...
```

`a2a/go.mod` carries a `replace` for `rpc` so a checkout builds without network access; consumers
ignore it and use the tagged `rpc` version. To regenerate `a2a/gen` from the vendored proto:
`cd a2a/internal/proto && buf generate` (needs `buf`, `protoc-gen-go` and `protoc-gen-connect-go`).

## Licence

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
