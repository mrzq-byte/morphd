package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadServerAndClientConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	srvPath := filepath.Join(dir, "server.json")
	srvJSON := `{
  "listen": "0.0.0.0:23234",
  "sni": "www.cisco.com",
  "dest": "www.cisco.com:443",
  "private_key": "deadbeef"
}`
	if err := os.WriteFile(srvPath, []byte(srvJSON), 0600); err != nil {
		t.Fatalf("WriteFile server.json: %v", err)
	}
	sc, err := LoadServerConfig(srvPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	if sc.Listen != "0.0.0.0:23234" || sc.SNI != "www.cisco.com" || sc.PrivateKey != "deadbeef" {
		t.Fatalf("unexpected ServerConfig values: %+v", sc)
	}
	if sc.Mode != "sni-adaptive" {
		t.Fatalf("expected default mode sni-adaptive, got %q", sc.Mode)
	}
	if sc.RequireAuth == nil || !*sc.RequireAuth {
		t.Fatalf("expected default require_auth=true")
	}
	if sc.AllowPrivate == nil || *sc.AllowPrivate {
		t.Fatalf("expected default allow_private=false")
	}

	cliPath := filepath.Join(dir, "client.json")
	cliJSON := `{
  "server": "203.0.113.10:23234",
  "public_key": "cafebabe"
}`
	if err := os.WriteFile(cliPath, []byte(cliJSON), 0600); err != nil {
		t.Fatalf("WriteFile client.json: %v", err)
	}
	cc, err := LoadClientConfig(cliPath)
	if err != nil {
		t.Fatalf("LoadClientConfig: %v", err)
	}
	if cc.Server != "203.0.113.10:23234" || cc.PublicKey != "cafebabe" {
		t.Fatalf("unexpected ClientConfig values: %+v", cc)
	}
	if cc.Socks != "127.0.0.1:10808" || cc.MaxConns != 2 || cc.Mode != "sni-adaptive" || cc.Fingerprint != "chrome" {
		t.Fatalf("unexpected ClientConfig defaults: %+v", cc)
	}
}
