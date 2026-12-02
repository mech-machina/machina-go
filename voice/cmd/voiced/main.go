// Command voiced serves the voice relay over HTTP behind static API keys.
//
// Routes: POST /v1/voice (X-API-Key required, body as voice.Request) and GET /healthz (open).
//
// Environment:
//
//	VOICE_API_KEYS          comma-separated accepted keys (required)
//	VOICE_PROVIDER          "chatterbox" or "elevenlabs" (required)
//	VOICE_CACHE_DIR         directory for cached audio (required)
//	VOICE_URL               Chatterbox base URL (required for chatterbox)
//	ELEVENLABS_API_KEY      ElevenLabs key (required for elevenlabs)
//	VOICE_ELEVENLABS_MODEL  ElevenLabs model_id (optional)
//	VOICE_DEFAULT_VOICE     voice used when a request names none (optional)
//	VOICE_ADDR              listen address (default ":8080")
//
// It serves plain HTTP: put TLS in front of it before keys cross an untrusted network.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mech-machina/machina-go/voice"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("voiced", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	handler, err := newHandler(os.Getenv, log)
	if err != nil {
		return err
	}
	addr := os.Getenv("VOICE_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	log.Info("voiced listening", "addr", addr)

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(drain); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// newHandler builds the routes from the environment read through getenv.
func newHandler(getenv func(string) string, log *slog.Logger) (http.Handler, error) {
	var keys [][sha256.Size]byte
	for _, k := range strings.Split(getenv("VOICE_API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, sha256.Sum256([]byte(k)))
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("VOICE_API_KEYS is required")
	}
	upstream, err := newUpstream(getenv)
	if err != nil {
		return nil, err
	}
	relay, err := voice.New(voice.Config{
		Upstream:     upstream,
		CacheDir:     getenv("VOICE_CACHE_DIR"),
		DefaultVoice: getenv("VOICE_DEFAULT_VOICE"),
		Logger:       log,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("POST /v1/voice", requireKey(keys, relay.Handler()))
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	return mux, nil
}

func newUpstream(getenv func(string) string) (voice.Upstream, error) {
	switch p := getenv("VOICE_PROVIDER"); p {
	case "chatterbox":
		url := getenv("VOICE_URL")
		if url == "" {
			return nil, errors.New("VOICE_URL is required for chatterbox")
		}
		return voice.Chatterbox{BaseURL: url}, nil
	case "elevenlabs":
		key := getenv("ELEVENLABS_API_KEY")
		if key == "" {
			return nil, errors.New("ELEVENLABS_API_KEY is required for elevenlabs")
		}
		return voice.ElevenLabs{APIKey: key, Model: getenv("VOICE_ELEVENLABS_MODEL")}, nil
	default:
		return nil, fmt.Errorf("VOICE_PROVIDER must be chatterbox or elevenlabs, got %q", p)
	}
}

// requireKey passes requests whose X-API-Key is one of keys. Keys are compared as digests, in
// constant time, so timing reveals neither a key nor its length.
func requireKey(keys [][sha256.Size]byte, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got := sha256.Sum256([]byte(req.Header.Get("X-API-Key")))
		ok := 0
		for _, k := range keys {
			ok |= subtle.ConstantTimeCompare(got[:], k[:])
		}
		if ok != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, req)
	})
}
