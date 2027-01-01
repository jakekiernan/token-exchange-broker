package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDemoConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "demo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer == "" || len(cfg.TrustedIssuers) != 4 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadDockerConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "docker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowPublic {
		t.Fatal("docker config should allow public listen")
	}
}

func TestValidateRejectsHMACAlg(t *testing.T) {
	cfg := validConfig()
	cfg.TrustedIssuers[0].Algorithms = []string{"HS256"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateRejectsPublicBind(t *testing.T) {
	cfg := validConfig()
	cfg.Listen = "0.0.0.0:8082"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestCheckFetchURL(t *testing.T) {
	if err := CheckFetchURL("https://issuer.example/jwks"); err != nil {
		t.Fatal(err)
	}
	if err := CheckFetchURL("http://127.0.0.1:8080/jwks"); err != nil {
		t.Fatal(err)
	}
	if err := CheckFetchURL("http://example.com/jwks"); err == nil {
		t.Fatal("expected error")
	}
}

func validConfig() *Config {
	return &Config{
		Issuer:     "http://127.0.0.1:8082",
		Audience:   "https://token-exchange.example/broker",
		PolicyFile: "policies/demo.cedar",
		TrustedIssuers: []TrustedIssuer{{
			ID: "github-actions", Kind: KindGitHub, Issuer: "http://127.0.0.1:8083",
			JWKSURL: "http://127.0.0.1:8083/jwks", Audience: "https://token-exchange.example/broker",
			Algorithms: []string{AlgES256},
		}},
		Audiences: []Audience{{Name: "api://orders", Scopes: []string{"orders:read"}}},
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(os.TempDir(), "missing-txb.yaml")); err == nil {
		t.Fatal("expected error")
	}
}
