// Package config loads process configuration for machina Go components from a layered stack of
// sources — struct defaults, an optional JSON file, and optional environment variables — using
// koanf (github.com/knadh/koanf) rather than a hand-rolled JSON-only reader. Each component
// still defines its own config struct (with `koanf:"..."` field tags) and gets the layered load
// for free, instead of every component re-rolling the same read-unmarshal-and-override
// boilerplate, or being locked into a single source (canopy-core's lib.Config does this once,
// bespoke to its own type and file-only; this generalizes the shape over any T via generics and
// adds an env layer on top).
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	koanfjson "github.com/knadh/koanf/parsers/json"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/providers/structs"
	"github.com/knadh/koanf/v2"
)

// Load builds a T by layering three sources, each overriding the last on any key both define:
//
//  1. def's own field values, as the baseline (via koanf's structs provider, tag "koanf").
//  2. a JSON file at path, if path is non-empty. A non-empty path that can't be read or parsed
//     is a real error (e.g. checkable with errors.Is(err, os.ErrNotExist)), never silently
//     skipped — the caller asked for that file explicitly.
//  3. environment variables named "<envPrefix><FIELD>" (matched case-insensitively against each
//     field's own "koanf" tag), if envPrefix is non-empty.
//
// Pass "" for path or envPrefix (or both) to skip that source; passing both "" makes Load
// equivalent to returning def, unmarshaled through koanf rather than a bare copy.
func Load[T any](path, envPrefix string, def T) (T, error) {
	k := koanf.New(".")

	if err := k.Load(structs.Provider(def, "koanf"), nil); err != nil {
		return def, fmt.Errorf("config: loading defaults: %w", err)
	}

	if path != "" {
		if err := k.Load(file.Provider(path), koanfjson.Parser()); err != nil {
			return def, fmt.Errorf("config: loading file %s: %w", path, err)
		}
	}

	if envPrefix != "" {
		cb := func(key string) string {
			return strings.ToLower(strings.TrimPrefix(key, envPrefix))
		}
		if err := k.Load(env.Provider(envPrefix, ".", cb), nil); err != nil {
			return def, fmt.Errorf("config: loading env: %w", err)
		}
	}

	out := def
	if err := k.Unmarshal("", &out); err != nil {
		return def, fmt.Errorf("config: unmarshaling: %w", err)
	}
	return out, nil
}

// Save marshals c as indented JSON and writes it to path. Independent of Load's koanf-based
// layering — a config value is only ever read through koanf, never round-tripped back through
// it, so this stays a plain, direct serialization using encoding/json's own "json" tags. A
// struct saved here and later Load-ed back needs matching "json" and "koanf" tags on every
// field (see config_test.go) — koanf's decoder does not fall back to a struct's plain field
// name or its "json" tag when a "koanf" tag is absent or spelled differently.
func Save[T any](path string, c T) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
