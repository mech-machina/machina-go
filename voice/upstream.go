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
	// Params validates a request's params and returns them in a canonical form (nil when there
	// are none), which is part of the cache key and is what Speech receives.
	Params(raw json.RawMessage) (json.RawMessage, error)
	// Speech returns WAV audio for text spoken in voice; the caller closes the body.
	Speech(ctx context.Context, c *http.Client, text, voice string, params json.RawMessage) (io.ReadCloser, error)
}

// Chatterbox is a Chatterbox TTS server, called on its /tts endpoint; voice is a predefined voice
// file name.
type Chatterbox struct {
	// BaseURL is the server base URL, e.g. "http://localhost:8004".
	BaseURL string
	// Seed is sent upstream when a request's params name none; zero means DefaultSeed.
	Seed int
}

func (u Chatterbox) seed() int {
	if u.Seed == 0 {
		return DefaultSeed
	}
	return u.Seed
}

// ID implements Upstream.
func (u Chatterbox) ID() string { return fmt.Sprintf("chatterbox-tts:%d", u.seed()) }

// Params implements Upstream with ChatterboxParams.
func (u Chatterbox) Params(raw json.RawMessage) (json.RawMessage, error) {
	return canonical[ChatterboxParams](raw)
}

// Speech implements Upstream.
func (u Chatterbox) Speech(ctx context.Context, c *http.Client, text, voice string, params json.RawMessage) (io.ReadCloser, error) {
	body := map[string]any{}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &body); err != nil {
			return nil, err
		}
	}
	if _, ok := body["seed"]; !ok {
		body["seed"] = u.seed()
	}
	body["text"] = text
	body["voice_mode"] = "predefined"
	body["predefined_voice_id"] = voice
	body["output_format"] = "wav"
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return postJSON(ctx, c, strings.TrimRight(u.BaseURL, "/")+"/tts", nil, payload)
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

// Params implements Upstream with ElevenLabsParams.
func (u ElevenLabs) Params(raw json.RawMessage) (json.RawMessage, error) {
	return canonical[ElevenLabsParams](raw)
}

// Speech implements Upstream.
func (u ElevenLabs) Speech(ctx context.Context, c *http.Client, text, voice string, params json.RawMessage) (io.ReadCloser, error) {
	if voice == "" {
		return nil, fmt.Errorf("elevenlabs needs a voice ID")
	}
	body := map[string]any{"text": text, "model_id": u.model()}
	if len(params) > 0 {
		body["voice_settings"] = params
	}
	payload, err := json.Marshal(body)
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
