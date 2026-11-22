module github.com/mech-machina/machina-go/a2a

go 1.24.2

require (
	connectrpc.com/connect v1.19.0
	github.com/mech-machina/machina-go/rpc v0.1.0
	google.golang.org/genproto/googleapis/api v0.0.0-20260209200024-4cfbd4190f57
	google.golang.org/protobuf v1.36.12
)


// Local development resolves rpc from the sibling directory. Consumers ignore replace directives
// in dependencies and use the tagged rpc/v0.1.0 above.
replace github.com/mech-machina/machina-go/rpc => ../rpc
