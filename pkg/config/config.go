package config

import (
	"encoding/json"
	"os"
)

// ServerConfig defines JSON configuration for `morphd server`.
type ServerConfig struct {
	Listen       string `json:"listen"`
	Dest         string `json:"dest"`
	SNI          string `json:"sni"`
	PrivateKey   string `json:"private_key"`
	ShortId      string `json:"short_id"`
	MorphSeed    string `json:"morph_seed"`
	Mode         string `json:"mode"`
	Profile      string `json:"profile"`
	RequireAuth  *bool  `json:"require_auth,omitempty"`
	AllowPrivate *bool  `json:"allow_private,omitempty"`
	Show         bool   `json:"show"`
}

// ClientConfig defines JSON configuration for `morphd client`.
type ClientConfig struct {
	Server    string `json:"server"`
	Socks     string `json:"socks"`
	SNI       string `json:"sni"`
	Dest      string `json:"dest"`
	PublicKey string `json:"public_key"`
	ShortId   string `json:"short_id"`
	MorphSeed string `json:"morph_seed"`
	Mode        string `json:"mode"`
	Fingerprint string `json:"fingerprint"`
	Profile     string `json:"profile"`
	MaxConns    int    `json:"max_conns"`
}

// DefaultServerConfig returns a ServerConfig populated with safe defaults.
func DefaultServerConfig() ServerConfig {
	reqAuth := true
	allowPriv := false
	return ServerConfig{
		Listen:       "127.0.0.1:8443",
		Dest:         "www.apple.com:443",
		SNI:          "www.apple.com",
		Mode:         "sni-adaptive",
		RequireAuth:  &reqAuth,
		AllowPrivate: &allowPriv,
	}
}

// DefaultClientConfig returns a ClientConfig populated with safe defaults.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Server:   "127.0.0.1:8443",
		Socks:    "127.0.0.1:10808",
		SNI:      "www.apple.com",
		Dest:     "www.apple.com:443",
		Mode:        "sni-adaptive",
		Fingerprint: "chrome",
		MaxConns:    2,
	}
}

// LoadServerConfig loads a JSON server configuration file, applying defaults for omitted fields.
func LoadServerConfig(path string) (ServerConfig, error) {
	cfg := DefaultServerConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Mode == "" {
		cfg.Mode = "sni-adaptive"
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8443"
	}
	if cfg.RequireAuth == nil {
		v := true
		cfg.RequireAuth = &v
	}
	if cfg.AllowPrivate == nil {
		v := false
		cfg.AllowPrivate = &v
	}
	return cfg, nil
}

// LoadClientConfig loads a JSON client configuration file, applying defaults for omitted fields.
func LoadClientConfig(path string) (ClientConfig, error) {
	cfg := DefaultClientConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Mode == "" {
		cfg.Mode = "sni-adaptive"
	}
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = "chrome"
	}
	if cfg.Socks == "" {
		cfg.Socks = "127.0.0.1:10808"
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 2
	}
	return cfg, nil
}
