package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("RIFF")) }))
	defer up.Close()
	env := map[string]string{
		"VOICE_API_KEYS":  "one, two",
		"VOICE_PROVIDER":  "chatterbox",
		"VOICE_URL":       up.URL,
		"VOICE_CACHE_DIR": t.TempDir(),
	}
	getenv := func(k string) string { return env[k] }
	log := slog.New(slog.DiscardHandler)

	h, err := newHandler(getenv, log)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, key string
		want              int
	}{
		{http.MethodPost, "/v1/voice", "", http.StatusUnauthorized},
		{http.MethodPost, "/v1/voice", "three", http.StatusUnauthorized},
		{http.MethodPost, "/v1/voice", "one", http.StatusOK},
		{http.MethodPost, "/v1/voice", "two", http.StatusOK},
		{http.MethodGet, "/healthz", "", http.StatusOK},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"text":"hi"}`))
		req.Header.Set("X-API-Key", tc.key)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s key %q: %d, want %d", tc.method, tc.path, tc.key, rec.Code, tc.want)
		}
	}

	for name, value := range map[string]string{"VOICE_API_KEYS": " , ", "VOICE_PROVIDER": "polly", "VOICE_URL": "", "VOICE_CACHE_DIR": ""} {
		old := env[name]
		env[name] = value
		if _, err := newHandler(getenv, log); err == nil {
			t.Errorf("%s=%q: want an error", name, value)
		}
		env[name] = old
	}
}
