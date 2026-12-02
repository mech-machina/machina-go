package voice

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func newRelay(t *testing.T, hits *atomic.Int32, status int) *Relay {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(status)
		_, _ = w.Write([]byte("RIFFwav"))
	}))
	t.Cleanup(up.Close)
	r, err := New(Config{Upstream: Chatterbox{BaseURL: up.URL}, CacheDir: t.TempDir(), DefaultVoice: "Abigail.wav"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func post(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	return rec
}

func TestCachesByText(t *testing.T) {
	var hits atomic.Int32
	h := newRelay(t, &hits, http.StatusOK).Handler()

	first := post(h, `{"text":"hello"}`)
	second := post(h, `{"text":"hello"}`)
	other := post(h, `{"text":"goodbye"}`)

	if first.Header().Get("X-Voice-Cache") != "miss" || second.Header().Get("X-Voice-Cache") != "hit" {
		t.Fatalf("cache headers: %q then %q", first.Header().Get("X-Voice-Cache"), second.Header().Get("X-Voice-Cache"))
	}
	if second.Body.String() != "RIFFwav" || other.Code != http.StatusOK {
		t.Fatalf("bad bodies: %q, other status %d", second.Body.String(), other.Code)
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", hits.Load())
	}
}

func TestBadRequests(t *testing.T) {
	var hits atomic.Int32
	h := newRelay(t, &hits, http.StatusOK).Handler()
	if c := post(h, `{"text":"  "}`).Code; c != http.StatusBadRequest {
		t.Fatalf("empty text: %d", c)
	}
	if c := post(h, `nope`).Code; c != http.StatusBadRequest {
		t.Fatalf("bad json: %d", c)
	}
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", rec.Code)
	}
}

func TestElevenLabsRequest(t *testing.T) {
	var gotPath, gotQuery, gotKey, gotBody string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		gotPath, gotQuery, gotKey, gotBody = req.URL.EscapedPath(), req.URL.RawQuery, req.Header.Get("xi-api-key"), string(b)
		_, _ = w.Write([]byte("RIFFwav"))
	}))
	t.Cleanup(up.Close)
	r, err := New(Config{
		Upstream:     ElevenLabs{APIKey: "secret", Model: "eleven_flash_v2_5", BaseURL: up.URL},
		CacheDir:     t.TempDir(),
		DefaultVoice: "voice/id",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := post(r.Handler(), `{"text":"hello"}`)
	if rec.Code != http.StatusOK || rec.Body.String() != "RIFFwav" || rec.Header().Get("Content-Type") != "audio/wav" {
		t.Fatalf("status %d body %q type %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}
	if gotPath != "/v1/text-to-speech/voice%2Fid" || gotQuery != "output_format=wav_24000" || gotKey != "secret" {
		t.Fatalf("path %q query %q key %q", gotPath, gotQuery, gotKey)
	}
	if gotBody != `{"model_id":"eleven_flash_v2_5","text":"hello"}` {
		t.Fatalf("body %s", gotBody)
	}
}

func TestElevenLabsNeedsVoice(t *testing.T) {
	r, err := New(Config{Upstream: ElevenLabs{APIKey: "k", BaseURL: "http://127.0.0.1:1"}, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if c := post(r.Handler(), `{"text":"hello"}`).Code; c != http.StatusBadGateway {
		t.Fatalf("no voice: status %d", c)
	}
}

func TestCacheKeySeparatesProviders(t *testing.T) {
	dir := t.TempDir()
	cb, err := New(Config{Upstream: Chatterbox{BaseURL: "http://x"}, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	el, err := New(Config{Upstream: ElevenLabs{APIKey: "k"}, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	flash, err := New(Config{Upstream: ElevenLabs{APIKey: "k", Model: "eleven_flash_v2_5"}, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Text: "hello", Voice: "v"}
	if cb.key(req) == el.key(req) || el.key(req) == flash.key(req) {
		t.Fatal("providers or models share a cache key")
	}
}

func TestUpstreamFailureNotCached(t *testing.T) {
	var hits atomic.Int32
	h := newRelay(t, &hits, http.StatusInternalServerError).Handler()
	post(h, `{"text":"x"}`)
	if c := post(h, `{"text":"x"}`).Code; c != http.StatusBadGateway {
		t.Fatalf("status %d", c)
	}
	if hits.Load() != 2 {
		t.Fatalf("failure was cached: hits=%d", hits.Load())
	}
}
