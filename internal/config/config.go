// Package config loads broker YAML and fills defaults.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// AlgES256 is ECDSA P-256 with SHA-256.
	AlgES256 = "ES256"
	// AlgRS256 is RSASSA-PKCS1-v1_5 with SHA-256.
	AlgRS256 = "RS256"

	// KindGitHub selects GitHub Actions OIDC claim extraction.
	KindGitHub = "github"
	// KindKubernetes selects projected service-account claim extraction.
	KindKubernetes = "kubernetes"
	// KindSPIFFE treats sub as a SPIFFE ID.
	KindSPIFFE = "spiffe"
	// KindTokenMint accepts RFC 9068 access tokens.
	KindTokenMint = "token_mint"
	// KindGeneric uses standard JWT claims only.
	KindGeneric = "generic"

	// DefaultTTL is the issued-token lifetime when unset.
	DefaultTTL = 5 * time.Minute
	// MaxTTL is the issued-token lifetime cap.
	MaxTTL = 15 * time.Minute
	// DefaultSkew is the JWT clock-skew allowance when unset.
	DefaultSkew = 60 * time.Second
	// DefaultActDepth is the delegation-chain cap when unset.
	DefaultActDepth = 3
	// MaxActDepthLimit is the largest configurable delegation-chain cap.
	MaxActDepthLimit = 8
)

// Duration is a YAML duration string such as "5m".
type Duration time.Duration

// Duration returns d as a time.Duration.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// Config is the broker process configuration.
type Config struct {
	Listen         string          `yaml:"listen"`
	AdminListen    string          `yaml:"admin_listen"`
	Issuer         string          `yaml:"issuer"`
	Audience       string          `yaml:"audience"`
	DataDir        string          `yaml:"data_dir"`
	SigningAlg     string          `yaml:"signing_alg"`
	AccessTokenTTL Duration        `yaml:"access_token_ttl"`
	ClockSkew      Duration        `yaml:"clock_skew"`
	MaxActDepth    int             `yaml:"max_act_depth"`
	PolicyFile     string          `yaml:"policy_file"`
	ClientID       string          `yaml:"client_id"`
	AllowPublic    bool            `yaml:"allow_public_listen"`
	TrustedIssuers []TrustedIssuer `yaml:"trusted_issuers"`
	Audiences      []Audience      `yaml:"audiences"`
}

// TrustedIssuer is an inbound JWT issuer the broker will accept.
type TrustedIssuer struct {
	ID           string   `yaml:"id"`
	Kind         string   `yaml:"kind"`
	Issuer       string   `yaml:"issuer"`
	JWKSURL      string   `yaml:"jwks_url"`
	DiscoveryURL string   `yaml:"discovery_url"`
	Audience     string   `yaml:"audience"`
	Algorithms   []string `yaml:"algorithms"`
	RequireTyp   string   `yaml:"require_typ"`
}

// Audience is a downstream resource the broker can mint tokens for.
type Audience struct {
	Name          string   `yaml:"name"`
	Scopes        []string `yaml:"scopes"`
	DefaultScopes []string `yaml:"default_scopes"`
}

// Load reads path and validates the result.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate fills defaults and rejects incomplete or unsafe settings.
// Public binds require AllowPublic; the admin listener stays loopback-only.
func (c *Config) Validate() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8082"
	}
	if c.AdminListen == "" {
		c.AdminListen = "127.0.0.1:9092"
	}
	if c.Issuer == "" {
		return fmt.Errorf("issuer is required")
	}
	if c.Audience == "" {
		return fmt.Errorf("audience is required")
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.SigningAlg == "" {
		c.SigningAlg = AlgES256
	}
	if c.SigningAlg != AlgES256 && c.SigningAlg != AlgRS256 {
		return fmt.Errorf("signing_alg must be ES256 or RS256")
	}
	if c.AccessTokenTTL == 0 {
		c.AccessTokenTTL = Duration(DefaultTTL)
	}
	if c.AccessTokenTTL.Duration() <= 0 || c.AccessTokenTTL.Duration() > MaxTTL {
		return fmt.Errorf("access_token_ttl must be between 1s and %s", MaxTTL)
	}
	if c.ClockSkew == 0 {
		c.ClockSkew = Duration(DefaultSkew)
	}
	if c.ClockSkew.Duration() < 0 || c.ClockSkew.Duration() > 5*time.Minute {
		return fmt.Errorf("clock_skew must be between 0 and 5m")
	}
	if c.MaxActDepth == 0 {
		c.MaxActDepth = DefaultActDepth
	}
	if c.MaxActDepth < 1 || c.MaxActDepth > MaxActDepthLimit {
		return fmt.Errorf("max_act_depth must be between 1 and %d", MaxActDepthLimit)
	}
	if c.PolicyFile == "" {
		return fmt.Errorf("policy_file is required")
	}
	if c.ClientID == "" {
		c.ClientID = "token-exchange-broker"
	}
	if err := checkListen(c.Listen, c.AllowPublic); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if err := checkListen(c.AdminListen, false); err != nil {
		return fmt.Errorf("admin_listen: %w", err)
	}
	if len(c.TrustedIssuers) == 0 {
		return fmt.Errorf("at least one trusted issuer is required")
	}
	seen := map[string]struct{}{}
	for i := range c.TrustedIssuers {
		iss := &c.TrustedIssuers[i]
		if err := iss.validate(); err != nil {
			return fmt.Errorf("trusted_issuers[%d]: %w", i, err)
		}
		if _, ok := seen[iss.Issuer]; ok {
			return fmt.Errorf("duplicate trusted issuer %q", iss.Issuer)
		}
		seen[iss.Issuer] = struct{}{}
	}
	if len(c.Audiences) == 0 {
		return fmt.Errorf("at least one audience is required")
	}
	audSeen := map[string]struct{}{}
	for i := range c.Audiences {
		a := &c.Audiences[i]
		if a.Name == "" {
			return fmt.Errorf("audiences[%d]: name is required", i)
		}
		if _, ok := audSeen[a.Name]; ok {
			return fmt.Errorf("duplicate audience %q", a.Name)
		}
		audSeen[a.Name] = struct{}{}
		if len(a.Scopes) == 0 {
			return fmt.Errorf("audience %q: scopes are required", a.Name)
		}
		if len(a.DefaultScopes) == 0 {
			a.DefaultScopes = append([]string{}, a.Scopes...)
		}
		for _, s := range a.DefaultScopes {
			if !contains(a.Scopes, s) {
				return fmt.Errorf("audience %q: default scope %q is not in scopes", a.Name, s)
			}
		}
	}
	return nil
}

func (t *TrustedIssuer) validate() error {
	if t.ID == "" || t.Issuer == "" {
		return fmt.Errorf("id and issuer are required")
	}
	if t.Kind == "" {
		t.Kind = KindGeneric
	}
	switch t.Kind {
	case KindGitHub, KindKubernetes, KindSPIFFE, KindTokenMint, KindGeneric:
	default:
		return fmt.Errorf("unknown kind %q", t.Kind)
	}
	if t.Audience == "" {
		return fmt.Errorf("audience is required")
	}
	if t.JWKSURL == "" && t.DiscoveryURL == "" {
		return fmt.Errorf("jwks_url or discovery_url is required")
	}
	if t.JWKSURL != "" {
		if err := CheckFetchURL(t.JWKSURL); err != nil {
			return fmt.Errorf("jwks_url: %w", err)
		}
	}
	if t.DiscoveryURL != "" {
		if err := CheckFetchURL(t.DiscoveryURL); err != nil {
			return fmt.Errorf("discovery_url: %w", err)
		}
	}
	if len(t.Algorithms) == 0 {
		t.Algorithms = []string{AlgES256}
	}
	for _, alg := range t.Algorithms {
		if alg != AlgES256 && alg != AlgRS256 {
			return fmt.Errorf("algorithm %q is not an accepted asymmetric algorithm", alg)
		}
	}
	if t.Kind == KindTokenMint && t.RequireTyp == "" {
		t.RequireTyp = "at+jwt"
	}
	return nil
}

// AudienceByName returns the named audience, or nil.
func (c *Config) AudienceByName(name string) *Audience {
	for i := range c.Audiences {
		if c.Audiences[i].Name == name {
			return &c.Audiences[i]
		}
	}
	return nil
}

// IssuerByISS returns the trusted issuer with this iss, or nil.
func (c *Config) IssuerByISS(iss string) *TrustedIssuer {
	for i := range c.TrustedIssuers {
		if c.TrustedIssuers[i].Issuer == iss {
			return &c.TrustedIssuers[i]
		}
	}
	return nil
}

// CheckFetchURL allows HTTPS, or HTTP on loopback for local demos.
func CheckFetchURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" && u.Host != "" {
		return nil
	}
	if u.Scheme == "http" && isLoopback(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("URL must be https, or http on loopback")
}

func checkListen(addr string, allowPublic bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if allowPublic {
		return nil
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return fmt.Errorf("refusing public bind %q without allow_public_listen", addr)
	}
	if host == "localhost" || isLoopback(host) {
		return nil
	}
	return fmt.Errorf("refusing non-loopback bind %q without allow_public_listen", addr)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// JoinScopes formats scopes for the OAuth scope claim.
func JoinScopes(scopes []string) string {
	return strings.Join(scopes, " ")
}
