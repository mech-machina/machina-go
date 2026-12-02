package voice

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// ChatterboxParams are the per-request settings Chatterbox accepts. A nil field is not sent, so
// the server's own setting applies (except Seed, see Chatterbox.Seed). Some models ignore some
// fields.
type ChatterboxParams struct {
	Temperature  *float64 `json:"temperature,omitempty"`
	Exaggeration *float64 `json:"exaggeration,omitempty"`
	CFGWeight    *float64 `json:"cfg_weight,omitempty"`
	SpeedFactor  *float64 `json:"speed_factor,omitempty"`
	Seed         *int     `json:"seed,omitempty"`
	Language     *string  `json:"language,omitempty"`
}

// ElevenLabsParams are the per-request voice_settings ElevenLabs accepts. A nil field is not sent.
type ElevenLabsParams struct {
	Stability       *float64 `json:"stability,omitempty"`
	SimilarityBoost *float64 `json:"similarity_boost,omitempty"`
	Style           *float64 `json:"style,omitempty"`
	Speed           *float64 `json:"speed,omitempty"`
	UseSpeakerBoost *bool    `json:"use_speaker_boost,omitempty"`
	CloneStrength   *float64 `json:"clone_strength,omitempty"`
}

// canonical decodes raw strictly into T and re-encodes it, so equal settings always have equal
// bytes. No settings (absent, null or {}) is nil.
func canonical[T any](raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var p T
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	out, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("invalid params: %w", err)
	}
	if string(out) == "{}" {
		return nil, nil
	}
	return out, nil
}
