// Package config holds the CLI's settings and its file paths.
package config

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Config is ~/.config/certifly/config.json.
type Config struct {
	Server string `json:"server"`
	// SKKey is the private key handle file of the security key (an ed25519-sk key), if one was made.
	SKKey string `json:"sk_key,omitempty"`
	// DefaultLogins maps a host group slug to the login picked first.
	DefaultLogins map[string]string `json:"default_logins,omitempty"`
	// Theme is "auto", "light" or "dark".
	Theme string `json:"theme"`
	// Colors is one of ColorSchemes.
	Colors string `json:"colors"`
	// Animations moves and fades things in the TUI.
	Animations bool `json:"animations"`
	// Mouse lets the TUI take clicks and the wheel.
	Mouse bool `json:"mouse"`
}

// The values Theme and Colors take, the default first.
var (
	Themes       = []string{"auto", "light", "dark"}
	ColorSchemes = []string{"certifly", "catppuccin", "terminal"}
)

// Default is the configuration before anything was set.
func Default() Config {
	return Config{Theme: Themes[0], Colors: ColorSchemes[0], Animations: true, Mouse: true}
}

// Dir is the CLI's own directory: $XDG_CONFIG_HOME/certifly or ~/.config/certifly.
func Dir() string {
	if dir := os.Getenv("CERTIFLY_CONFIG_DIR"); dir != "" {
		return dir
	}
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "certifly")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".certifly"
	}
	return filepath.Join(home, ".config", "certifly")
}

// Path is the config file.
func Path() string { return filepath.Join(Dir(), "config.json") }

// Load reads the config, or the defaults when there is none yet.
func Load() (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(Path())
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	if !slices.Contains(Themes, cfg.Theme) {
		cfg.Theme = Themes[0]
	}
	if !slices.Contains(ColorSchemes, cfg.Colors) {
		cfg.Colors = ColorSchemes[0]
	}
	return cfg, nil
}

// Save writes the config, readable only by its owner.
func (c Config) Save() error {
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(Path(), append(data, '\n'), 0o600)
}

// NormalizeServer turns "certifly.example" into "https://certifly.example".
func NormalizeServer(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

// WriteFileAtomic writes through a temporary file and a rename, so readers never see half a file.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
