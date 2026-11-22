package a2a_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/mech-machina/machina-go/a2a"
	a2av1 "github.com/mech-machina/machina-go/a2a/gen/a2a/v1"
	"github.com/mech-machina/machina-go/a2a/gen/a2a/v1/a2av1connect"
	"github.com/mech-machina/machina-go/a2a/jsonrpc"
)

// echoAgent is the smallest possible Handler — enough to prove Mount, auth, the generated
// client, and the JSON-RPC adapter all actually interoperate end to end.
type echoAgent struct {
	a2av1connect.UnimplementedA2AServiceHandler
}

func (echoAgent) SendMessage(ctx context.Context, req *connect.Request[a2av1.SendMessageRequest]) (*connect.Response[a2av1.SendMessageResponse], error) {
	return connect.NewResponse(&a2av1.SendMessageResponse{
		Payload: &a2av1.SendMessageResponse_Message{Message: req.Msg.GetMessage()},
	}), nil
}

func TestMountAndClient_RoundTrip(t *testing.T) {
	card := &a2av1.AgentCard{Name: "echo-agent", Version: "0.0.1"}

	mux := http.NewServeMux()
	a2a.Mount(mux, echoAgent{}, a2a.ServeOptions{
		Interceptors: []connect.Interceptor{a2a.NewAuthInterceptor(a2a.NoopAuthenticator)},
		AgentCard:    card,
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Well-known agent card is plain HTTP+JSON, no envelope.
	resp, err := http.Get(srv.URL + "/.well-known/agent-card.json")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("agent card fetch: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Connect client round-trip through the mounted handler.
	client := a2a.NewClient(http.DefaultClient, srv.URL)
	sendResp, err := client.SendMessage(context.Background(), connect.NewRequest(&a2av1.SendMessageRequest{
		Message: &a2av1.Message{MessageId: "m1"},
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if got := sendResp.Msg.GetMessage().GetMessageId(); got != "m1" {
		t.Fatalf("echoed message id = %q, want %q", got, "m1")
	}

	// Same call through the JSON-RPC adapter fronting the same client.
	jsonrpcSrv := httptest.NewServer(jsonrpc.Handler(client))
	defer jsonrpcSrv.Close()

	body := `{"jsonrpc":"2.0","method":"message/send","id":"1","params":{"message":{"messageId":"m2"}}}`
	jr, err := http.Post(jsonrpcSrv.URL, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("jsonrpc post: %v", err)
	}
	defer jr.Body.Close()
	if jr.StatusCode != http.StatusOK {
		t.Fatalf("jsonrpc status = %d", jr.StatusCode)
	}
}
