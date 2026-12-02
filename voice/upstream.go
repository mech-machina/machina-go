package voice

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Upstream is the text-to-speech server a Relay forwards cache misses to.
type Upstream interface {
	// ID names every setting that shapes the audio (provider, model, seed, format). It is part of
	// the cache key, so switching providers or models never serves the other's audio.
	ID() string
	// Speech returns WAV audio for text spoken in voice; the caller closes the body.
	Speech(ctx context.Context, c *http.Client, text, voice string) (io.ReadCloser, error)
}

// Chatterbox is an OpenAI-compatible Chatterbox server; voice is a voice file name.
type Chatterbox struct {
	// BaseURL is the server base URL, e.g. "http://localhost:8004".
	BaseURL string
	// Seed is sent upstream; zero means DefaultSeed.
	Seed int
}

func (u Chatterbox) seed() int {
	if u.Seed == 0 {
		return DefaultSeed
	}
	return u.Seed
}

// ID implements Upstream.
func (u Chatterbox) ID() string { return fmt.Sprintf("chatterbox:%d", u.seed()) }

// Speech implements Upstream.
func (u Chatterbox) Speech(ctx context.Context, c *http.Client, text, voice string) (io.ReadCloser, error) {
	payload, err := json.Marshal(map[string]any{
		"model":           "chatterbox",
		"input":           text,
		"voice":           voice,
		"response_format": "wav",
		"seed":            u.seed(),
	})
	if err != nil {
		return nil, err
	}
	return postJSON(ctx, c, strings.TrimRight(u.BaseURL, "/")+"/v1/audio/speech", nil, payload)
}

const (
	// DefaultElevenLabsURL is the ElevenLabs API base URL.
	DefaultElevenLabsURL = "https://api.elevenlabs.io"
	// DefaultElevenLabsModel is ElevenLabs' documented default model.
	DefaultElevenLabsModel = "eleven_multilingual_v2"

	// elevenLabsFormat is a WAV output every plan may request; the 44.1 and 48 kHz variants
	// need the Pro tier (elevenlabs.io/docs/api-reference/text-to-speech/convert).
	elevenLabsFormat = "wav_24000"
)

// ElevenLabs is the ElevenLabs text-to-speech API; voice is a voice ID, not a name.
type ElevenLabs struct {
	APIKey string
	// Model is the model_id; empty means DefaultElevenLabsModel.
	Model string
	// BaseURL overrides DefaultElevenLabsURL (a regional endpoint, or a test server).
	BaseURL string
}

func (u ElevenLabs) model() string {
	if u.Model == "" {
		return DefaultElevenLabsModel
	}
	return u.Model
}

// ID implements Upstream.
func (u ElevenLabs) ID() string { return "elevenlabs:" + u.model() + ":" + elevenLabsFormat }

// Speech implements Upstream.
func (u ElevenLabs) Speech(ctx context.Context, c *http.Client, text, voice string) (io.ReadCloser, error) {
	if voice == "" {
		return nil, fmt.Errorf("elevenlabs needs a voice ID")
	}
	payload, err := json.Marshal(map[string]any{"text": text, "model_id": u.model()})
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(u.BaseURL, "/")
	if base == "" {
		base = DefaultElevenLabsURL
	}
	endpoint := base + "/v1/text-to-speech/" + url.PathEscape(voice) + "?output_format=" + elevenLabsFormat
	return postJSON(ctx, c, endpoint, http.Header{"Xi-Api-Key": {u.APIKey}}, payload)
}

// postJSON sends a JSON body and returns the response body of a 200 reply. Any other status is an error
// carrying the status and the start of the reply (never the request headers, which hold the key).
func postJSON(ctx context.Context, c *http.Client, endpoint string, header http.Header, payload []byte) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream request: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return nil, fmt.Errorf("upstream returned HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(snippet))
	}
	return resp.Body, nil
}
