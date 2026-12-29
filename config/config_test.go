package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type testConfig struct {
	Name    string `koanf:"name" json:"name"`
	Port    int    `koanf:"port" json:"port"`
	Enabled bool   `koanf:"enabled" json:"enabled"`
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	want := testConfig{Name: "relay", Port: 8091, Enabled: true}

	if err := Save(path, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(path, "", testConfig{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got != want {
		t.Errorf("Load = %+v, want %+v", got, want)
	}
}

func TestLoadPartialFileFillsFromDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"name":"relay"}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	def := testConfig{Name: "default", Port: 9090, Enabled: true}
	got, err := Load(path, "", def)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := testConfig{Name: "relay", Port: 9090, Enabled: true} // name overridden, rest from def
	if got != want {
		t.Errorf("Load = %+v, want %+v", got, want)
	}
}

func TestLoadMissingFileReturnsErrorAndDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.json")
	def := testConfig{Name: "default", Port: 9090}

	got, err := Load(path, "", def)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load err = %v, want os.ErrNotExist", err)
	}
	if got != def {
		t.Errorf("Load on error = %+v, want def %+v", got, def)
	}
}

func TestLoadInvalidJSONReturnsErrorAndDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`not json`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	def := testConfig{Name: "default"}
	got, err := Load(path, "", def)
	if err == nil {
		t.Fatal("Load: want error for invalid JSON, got nil")
	}
	if got != def {
		t.Errorf("Load on error = %+v, want def %+v", got, def)
	}
}

func TestLoadEnvOverridesFileAndDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"name":"relay","port":8091}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("TESTCFG_PORT", "9999")
	t.Setenv("TESTCFG_ENABLED", "true")

	def := testConfig{Name: "default", Port: 9090, Enabled: false}
	got, err := Load(path, "TESTCFG_", def)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := testConfig{Name: "relay", Port: 9999, Enabled: true} // name from file, port/enabled from env
	if got != want {
		t.Errorf("Load = %+v, want %+v", got, want)
	}
}

func TestLoadEnvOnlyNoFile(t *testing.T) {
	t.Setenv("TESTCFG_NAME", "from-env")

	def := testConfig{Name: "default", Port: 9090, Enabled: true}
	got, err := Load("", "TESTCFG_", def)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := testConfig{Name: "from-env", Port: 9090, Enabled: true}
	if got != want {
		t.Errorf("Load = %+v, want %+v", got, want)
	}
}
