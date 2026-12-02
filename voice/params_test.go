package voice

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParams(t *testing.T) {
	var path, body string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		path, body = req.URL.Path, string(b)
		_, _ = w.Write([]byte("RIFFwav"))
	}))
	t.Cleanup(up.Close)

	for _, tc := range []struct {
		name           string
		upstream       Upstream
		params, path   string
		body, rejected string
	}{
		{
			name: "chatterbox", upstream: Chatterbox{BaseURL: up.URL},
			params: `{"temperature":0.9,"seed":0}`, path: "/tts",
			body:     `{"output_format":"wav","predefined_voice_id":"v","seed":0,"temperature":0.9,"text":"hi","voice_mode":"predefined"}`,
			rejected: `{"stability":1}`,
		},
		{
			name: "elevenlabs", upstream: ElevenLabs{APIKey: "k", BaseURL: up.URL},
			params: `{"style":0,"stability":0.2}`, path: "/v1/text-to-speech/v",
			body:     `{"model_id":"eleven_multilingual_v2","text":"hi","voice_settings":{"stability":0.2,"style":0}}`,
			rejected: `{"exaggeration":1}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(Config{Upstream: tc.upstream, CacheDir: t.TempDir(), DefaultVoice: "v"})
			if err != nil {
				t.Fatal(err)
			}
			h := r.Handler()
			send := func(params string) *httptest.ResponseRecorder {
				return post(h, `{"text":"hi","params":`+params+`}`)
			}
			if c := send(tc.params).Code; c != http.StatusOK || path != tc.path || body != tc.body {
				t.Fatalf("status %d path %q body %s", c, path, body)
			}
			if got := send(`{}`).Header().Get("X-Voice-Cache"); got != "miss" {
				t.Errorf("other params: cache %q, want miss", got)
			}
			if got := send(`null`).Header().Get("X-Voice-Cache"); got != "hit" {
				t.Errorf("null after {}: cache %q, want hit", got)
			}
			for _, bad := range []string{tc.rejected, `5`, `{"seed":"x"}`} {
				if c := send(bad).Code; c != http.StatusBadRequest {
					t.Errorf("params %s: status %d, want 400", bad, c)
				}
			}
		})
	}
}
