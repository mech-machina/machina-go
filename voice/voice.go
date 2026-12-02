// Package voice is a caching HTTP relay for a text-to-speech server: Chatterbox or ElevenLabs,
// see Upstream.
//
// A request's text (with voice, params and the upstream's settings) is hashed with SHA-256; the hash names
// the audio file in an on-disk cache. A cache hit is served from disk, a miss is synthesized
// upstream, stored and served.
//
// The handler does no authentication or rate limiting, and every cache miss may cost money at the
// provider: wrap it in the caller's own middleware. The cache has no size limit or eviction.
package voice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultSeed is the Chatterbox seed used when none is set; a fixed seed keeps a voice sounding
	// the same across runs.
	DefaultSeed = 42

	maxRequestBytes = 64 << 10
	maxAudioBytes   = 64 << 20
	audioExt        = ".wav"
)

// Config configures a Relay.
type Config struct {
	// Upstream synthesizes cache misses; required.
	Upstream Upstream
	// CacheDir holds the cached audio files; created if missing.
	CacheDir string
	// DefaultVoice is used when a request names none: a voice file name for Chatterbox (e.g.
	// "Abigail.wav"), a voice ID for ElevenLabs.
	DefaultVoice string
	// Client is the upstream HTTP client; nil means one with a 2 minute timeout.
	Client *http.Client
	// Logger receives cache and upstream events; nil means slog.Default().
	Logger *slog.Logger
}

// Relay serves cached text-to-speech audio.
type Relay struct {
	upstream Upstream
	dir      string
	voice    string
	client   *http.Client
	log      *slog.Logger
}

// New validates cfg and creates the cache directory.
func New(cfg Config) (*Relay, error) {
	if cfg.Upstream == nil {
		return nil, errors.New("voice: Upstream is required")
	}
	if cfg.CacheDir == "" {
		return nil, errors.New("voice: CacheDir is required")
	}
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("voice: create cache dir: %w", err)
	}
	r := &Relay{
		upstream: cfg.Upstream,
		dir:      cfg.CacheDir,
		voice:    cfg.DefaultVoice,
		client:   cfg.Client,
		log:      cfg.Logger,
	}
	if r.client == nil {
		r.client = &http.Client{Timeout: 2 * time.Minute}
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	return r, nil
}

// Request is the JSON body the handler accepts.
type Request struct {
	Text  string `json:"text"`
	Voice string `json:"voice,omitempty"`
	// Params are the upstream's voice settings for this request: ChatterboxParams or
	// ElevenLabsParams. Unknown fields are refused.
	Params json.RawMessage `json:"params,omitempty"`
}

// Handler returns the handler to mount on a router: POST a JSON Request, get audio/wav back.
// The X-Voice-Cache response header is "hit" or "miss".
func (r *Relay) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body Request
		dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxRequestBytes))
		if err := dec.Decode(&body); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		body.Text = strings.TrimSpace(body.Text)
		if body.Text == "" {
			http.Error(w, "text is required", http.StatusBadRequest)
			return
		}
		if body.Voice == "" {
			body.Voice = r.voice
		}

		params, err := r.upstream.Params(body.Params)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		body.Params = params

		path := filepath.Join(r.dir, r.key(body)+audioExt)
		state := "hit"
		if _, err := os.Stat(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				r.log.Error("voice: stat cache", "path", path, "err", err)
				http.Error(w, "cache error", http.StatusInternalServerError)
				return
			}
			state = "miss"
			if err := r.synthesize(req.Context(), body, path); err != nil {
				r.log.Error("voice: synthesize", "err", err)
				http.Error(w, "speech synthesis failed", http.StatusBadGateway)
				return
			}
		}

		f, err := os.Open(path)
		if err != nil {
			r.log.Error("voice: open cache", "path", path, "err", err)
			http.Error(w, "cache error", http.StatusInternalServerError)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "audio/wav")
		w.Header().Set("X-Voice-Cache", state)
		http.ServeContent(w, req, "", time.Time{}, f)
	}
}

// key is the hex SHA-256 of the upstream's ID, voice, canonical params and text: changing any of
// them changes the audio.
func (r *Relay) key(b Request) string {
	h := sha256.New()
	// Params is compact JSON, which holds no NUL, so it cannot run into the text.
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s", r.upstream.ID(), b.Voice, b.Params, b.Text)
	return hex.EncodeToString(h.Sum(nil))
}

// synthesize asks the upstream for audio and stores it at path atomically (temp file + rename), so a
// concurrent identical request never reads a partial file.
func (r *Relay) synthesize(ctx context.Context, b Request, path string) error {
	audio, err := r.upstream.Speech(ctx, r.client, b.Text, b.Voice, b.Params)
	if err != nil {
		return err
	}
	defer audio.Close()

	tmp, err := os.CreateTemp(r.dir, "synth-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(audio, maxAudioBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("read upstream audio: %w", err)
	}
	if n == 0 || n > maxAudioBytes {
		return fmt.Errorf("upstream audio has bad size %d", n)
	}
	return os.Rename(tmp.Name(), path)
}
