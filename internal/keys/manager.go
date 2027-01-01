// Package keys stores broker signing keys and publishes the JWKS.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
)

const (
	dirMode  = 0o700
	fileMode = 0o600
)

// Key is one signing key. RetiredAt is set after rotation.
type Key struct {
	KID       string
	Alg       string
	Signer    crypto.Signer
	Public    crypto.PublicKey
	RetiredAt *time.Time
}

// Manager loads keys from dir and publishes current public keys.
type Manager struct {
	mu      sync.Mutex
	dir     string
	alg     string
	clock   clock.Clock
	retain  time.Duration
	active  *Key
	retired []*Key
}

type diskMeta struct {
	ActiveKID string            `json:"active_kid"`
	Keys      []diskKeyMetadata `json:"keys"`
}

type diskKeyMetadata struct {
	KID       string     `json:"kid"`
	Alg       string     `json:"alg"`
	RetiredAt *time.Time `json:"retired_at,omitempty"`
}

// NewManager loads keys from dir, or creates an active key if none exist.
// retain is how long a retired public key stays on the JWKS.
func NewManager(dir, alg string, clk clock.Clock, retain time.Duration) (*Manager, error) {
	if clk == nil {
		clk = clock.Real{}
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, alg: alg, clock: clk, retain: retain}
	if err := m.loadOrCreate(); err != nil {
		return nil, err
	}
	return m, nil
}

// Active returns the key used for new signatures.
func (m *Manager) Active() *Key {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// Lookup returns a published key by kid, including recently retired keys.
func (m *Manager) Lookup(kid string) *Key {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	if m.active != nil && m.active.KID == kid {
		return m.active
	}
	for _, k := range m.retired {
		if k.KID == kid {
			return k
		}
	}
	return nil
}

// Rotate installs a new active key and keeps the previous public key until retain elapses.
func (m *Manager) Rotate() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next, err := generate(m.alg)
	if err != nil {
		return err
	}
	now := m.clock.Now().UTC()
	if m.active != nil {
		retired := *m.active
		retired.RetiredAt = &now
		m.retired = append(m.retired, &retired)
	}
	m.active = next
	m.purgeLocked()
	return m.persistLocked()
}

// JWKS returns the public key set.
func (m *Manager) JWKS() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	keys := make([]map[string]any, 0, 1+len(m.retired))
	if m.active != nil {
		jwk, err := publicJWK(m.active)
		if err != nil {
			return nil, err
		}
		keys = append(keys, jwk)
	}
	for _, k := range m.retired {
		jwk, err := publicJWK(k)
		if err != nil {
			return nil, err
		}
		keys = append(keys, jwk)
	}
	return json.Marshal(map[string]any{"keys": keys})
}

func (m *Manager) loadOrCreate() error {
	metaPath := filepath.Join(m.dir, "keys.json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		key, err := generate(m.alg)
		if err != nil {
			return err
		}
		m.active = key
		return m.persistLocked()
	}
	var meta diskMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return err
	}
	for _, km := range meta.Keys {
		key, err := loadKey(filepath.Join(m.dir, km.KID+".pem"), km)
		if err != nil {
			return err
		}
		if km.KID == meta.ActiveKID {
			m.active = key
			continue
		}
		m.retired = append(m.retired, key)
	}
	if m.active == nil {
		return fmt.Errorf("active signing key missing")
	}
	m.purgeLocked()
	return nil
}

func (m *Manager) persistLocked() error {
	meta := diskMeta{ActiveKID: m.active.KID}
	all := append([]*Key{m.active}, m.retired...)
	for _, k := range all {
		if err := writeKey(filepath.Join(m.dir, k.KID+".pem"), k); err != nil {
			return err
		}
		meta.Keys = append(meta.Keys, diskKeyMetadata{KID: k.KID, Alg: k.Alg, RetiredAt: k.RetiredAt})
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(m.dir, "keys.json"), raw)
}

func (m *Manager) purgeLocked() {
	if m.retain <= 0 {
		return
	}
	now := m.clock.Now()
	kept := m.retired[:0]
	for _, k := range m.retired {
		if k.RetiredAt != nil && now.After(k.RetiredAt.Add(m.retain)) {
			_ = os.Remove(filepath.Join(m.dir, k.KID+".pem"))
			continue
		}
		kept = append(kept, k)
	}
	m.retired = kept
}

func generate(alg string) (*Key, error) {
	switch alg {
	case config.AlgES256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		kid, err := thumbprintEC(&priv.PublicKey)
		if err != nil {
			return nil, err
		}
		return &Key{KID: kid, Alg: alg, Signer: priv, Public: &priv.PublicKey}, nil
	case config.AlgRS256:
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		kid, err := thumbprintRSA(&priv.PublicKey)
		if err != nil {
			return nil, err
		}
		return &Key{KID: kid, Alg: alg, Signer: priv, Public: &priv.PublicKey}, nil
	default:
		return nil, fmt.Errorf("unsupported alg")
	}
}

func writeKey(path string, key *Key) error {
	der, err := x509.MarshalPKCS8PrivateKey(key.Signer)
	if err != nil {
		return err
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return writeFile(path, block)
}

func loadKey(path string, meta diskKeyMetadata) (*Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// Group or world access would expose the signing key on a shared host.
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing key file %s with permissions %o", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("invalid pem in %s", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	switch k := parsed.(type) {
	case *ecdsa.PrivateKey:
		return &Key{KID: meta.KID, Alg: meta.Alg, Signer: k, Public: &k.PublicKey, RetiredAt: meta.RetiredAt}, nil
	case *rsa.PrivateKey:
		return &Key{KID: meta.KID, Alg: meta.Alg, Signer: k, Public: &k.PublicKey, RetiredAt: meta.RetiredAt}, nil
	default:
		return nil, fmt.Errorf("unsupported private key type")
	}
}

func publicJWK(key *Key) (map[string]any, error) {
	switch pub := key.Public.(type) {
	case *ecdsa.PublicKey:
		x, y, err := coordBytes(pub)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"kid": key.KID,
			"use": "sig",
			"alg": key.Alg,
			"x":   base64.RawURLEncoding.EncodeToString(x),
			"y":   base64.RawURLEncoding.EncodeToString(y),
		}, nil
	case *rsa.PublicKey:
		return map[string]any{
			"kty": "RSA",
			"kid": key.KID,
			"use": "sig",
			"alg": key.Alg,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported public key")
	}
}

func thumbprintEC(pub *ecdsa.PublicKey) (string, error) {
	x, y, err := coordBytes(pub)
	if err != nil {
		return "", err
	}
	canon := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(x),
		base64.RawURLEncoding.EncodeToString(y),
	)
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}

func thumbprintRSA(pub *rsa.PublicKey) (string, error) {
	canon := fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`,
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
	)
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}

func coordBytes(pub *ecdsa.PublicKey) ([]byte, []byte, error) {
	raw, err := pub.Bytes()
	if err != nil {
		return nil, nil, err
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, nil, fmt.Errorf("unexpected P-256 encoding")
	}
	return raw[1:33], raw[33:], nil
}

func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, fileMode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, fileMode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ParseP256 builds a P-256 public key from JWK x/y coordinates.
func ParseP256(x, y []byte) (*ecdsa.PublicKey, error) {
	if len(x) == 0 || len(y) == 0 || len(x) > 32 || len(y) > 32 {
		return nil, fmt.Errorf("invalid P-256 coordinate length")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	copy(raw[1+32-len(x):33], x)
	copy(raw[33+32-len(y):], y)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}
