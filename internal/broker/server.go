// Package broker implements the RFC 8693 token exchange HTTP service.
package broker

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/audit"
	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/identity"
	"github.com/jakekiernan/token-exchange-broker/internal/issue"
	"github.com/jakekiernan/token-exchange-broker/internal/jwks"
	"github.com/jakekiernan/token-exchange-broker/internal/jwtin"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
	"github.com/jakekiernan/token-exchange-broker/internal/policy"
	"github.com/jakekiernan/token-exchange-broker/internal/replay"
)

const (
	maxBody = 64 << 10

	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeJWT       = "urn:ietf:params:oauth:token-type:jwt"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
)

// Server is the token exchange HTTP service.
type Server struct {
	cfg      *config.Config
	keys     *keys.Manager
	verify   *jwtin.Verifier
	replay   *replay.Cache
	policy   *policy.Engine
	audit    *audit.Logger
	clock    clock.Clock
	log      *slog.Logger
	adminTok string
	limitMu  sync.Mutex
	limits   map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Options configures a Server.
type Options struct {
	Config     *config.Config
	Keys       *keys.Manager
	JWKS       *jwks.Fetcher
	Policy     *policy.Engine
	Clock      clock.Clock
	Logger     *slog.Logger
	AdminToken string
}

// New constructs a Server.
func New(opt Options) (*Server, error) {
	if opt.Config == nil || opt.Keys == nil || opt.Policy == nil {
		return nil, fmt.Errorf("config, keys, and policy are required")
	}
	if opt.Clock == nil {
		opt.Clock = clock.Real{}
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.JWKS == nil {
		opt.JWKS = jwks.New(nil)
	}
	return &Server{
		cfg:      opt.Config,
		keys:     opt.Keys,
		verify:   jwtin.New(opt.Config, opt.JWKS, opt.Keys, opt.Clock),
		replay:   replay.New(opt.Clock, 0),
		policy:   opt.Policy,
		audit:    audit.New(opt.Logger),
		clock:    opt.Clock,
		log:      opt.Logger,
		adminTok: opt.AdminToken,
		limits:   map[string]*bucket{},
	}, nil
}

// Handler returns the public mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /jwks", s.handleJWKS)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleMetadata)
	mux.HandleFunc("POST /token", s.handleToken)
	return mux
}

// AdminHandler returns the admin mux.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/v1/keys/rotate", s.handleRotate)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	raw, err := s.keys.JWKS()
	if err != nil {
		http.Error(w, "jwks unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=60")
	_, _ = w.Write(raw)
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	issuer := strings.TrimRight(s.cfg.Issuer, "/")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.cfg.Issuer,
		"token_endpoint":                        issuer + "/token",
		"jwks_uri":                              issuer + "/jwks",
		"grant_types_supported":                 []string{grantTokenExchange},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"response_types_supported":              []string{},
		"scopes_supported":                      allScopes(s.cfg),
	})
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := s.keys.Rotate(); err != nil {
		http.Error(w, "rotate failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "rotated"})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if !s.allow(clientIP(r)) {
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "rate limited")
		return
	}
	form, err := readForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed token request")
		return
	}
	if form.Get("grant_type") != grantTokenExchange {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be token-exchange")
		return
	}
	subjectRaw := form.Get("subject_token")
	subjectType := form.Get("subject_token_type")
	if subjectRaw == "" || subjectType == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token and subject_token_type are required")
		return
	}
	if subjectType != tokenTypeJWT && subjectType != tokenTypeAccess {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "unsupported subject_token_type")
		return
	}
	requestedType := form.Get("requested_token_type")
	if requestedType != "" && requestedType != tokenTypeAccess && requestedType != tokenTypeJWT {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "unsupported requested_token_type")
		return
	}
	audience := form.Get("audience")
	if audience == "" {
		audience = form.Get("resource")
	}
	if audience == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "audience is required")
		return
	}
	audCfg := s.cfg.AudienceByName(audience)
	if audCfg == nil {
		s.deny(w, audit.Event{Decision: "deny", Reason: "unknown_audience", Audience: audience, Error: "invalid_target"},
			http.StatusBadRequest, "invalid_target", "unknown audience")
		return
	}

	subject, err := s.verify.Verify(r.Context(), subjectRaw)
	if err != nil {
		s.deny(w, audit.Event{Decision: "deny", Reason: "invalid_subject", Audience: audience, Error: "invalid_grant"},
			http.StatusBadRequest, "invalid_grant", "subject token rejected")
		return
	}

	actorRaw := form.Get("actor_token")
	var actor *jwtin.Token
	action := policy.ActionImpersonate
	if actorRaw != "" {
		actorType := form.Get("actor_token_type")
		if actorType != tokenTypeJWT && actorType != tokenTypeAccess {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "actor_token_type is required")
			return
		}
		if actorRaw == subjectRaw {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "actor_token must differ from subject_token")
			return
		}
		actor, err = s.verify.Verify(r.Context(), actorRaw)
		if err != nil {
			s.deny(w, audit.Event{Decision: "deny", Reason: "invalid_actor", IssuerID: subject.IssuerID, Subject: subject.Subject, Audience: audience, Error: "invalid_grant"},
				http.StatusBadRequest, "invalid_grant", "actor token rejected")
			return
		}
		action = policy.ActionDelegate
	}

	if err := s.replay.Consume(subject.Issuer, subject.ID, subject.ExpiresAt.Add(s.cfg.ClockSkew.Duration())); err != nil {
		s.deny(w, audit.Event{Decision: "deny", Reason: "replay", IssuerID: subject.IssuerID, Subject: subject.Subject, Audience: audience, Error: "invalid_grant"},
			http.StatusBadRequest, "invalid_grant", "subject token replay")
		return
	}
	if actor != nil {
		if err := s.replay.Consume(actor.Issuer, actor.ID, actor.ExpiresAt.Add(s.cfg.ClockSkew.Duration())); err != nil {
			s.deny(w, audit.Event{Decision: "deny", Reason: "replay", IssuerID: subject.IssuerID, Subject: subject.Subject, ActorID: actor.IssuerID, Actor: actor.Subject, Audience: audience, Error: "invalid_grant"},
				http.StatusBadRequest, "invalid_grant", "actor token replay")
			return
		}
	}

	scopes, err := requestedScopes(form.Get("scope"), audCfg)
	if err != nil {
		s.deny(w, audit.Event{Decision: "deny", Reason: "invalid_scope", IssuerID: subject.IssuerID, Subject: subject.Subject, Audience: audience, Error: "invalid_scope"},
			http.StatusBadRequest, "invalid_scope", "requested scope is not allowed")
		return
	}

	var issuedAct *jwtin.Act
	depth := 0
	if actor != nil {
		issuedAct = &jwtin.Act{Subject: actor.Subject, Issuer: actor.Issuer, Act: actor.Act}
		depth = issuedAct.Depth()
		if depth > s.cfg.MaxActDepth {
			s.deny(w, audit.Event{Decision: "deny", Reason: "chain_depth", IssuerID: subject.IssuerID, Subject: subject.Subject, ActorID: actor.IssuerID, Actor: actor.Subject, Audience: audience, Action: action, ChainDepth: depth, Error: "invalid_request"},
				http.StatusBadRequest, "invalid_request", "delegation chain exceeds max depth")
			return
		}
	}

	subjID := identity.FromToken(subject)
	var actorID *identity.Workload
	if actor != nil {
		id := identity.FromToken(actor)
		actorID = &id
	}
	decision := s.policy.Evaluate(policy.Request{
		Action:     action,
		Audience:   audience,
		Scopes:     scopes,
		Subject:    subjID,
		Actor:      actorID,
		ChainDepth: depth,
	})
	if !decision.Allowed {
		reason := "policy_deny"
		if decision.Error != "" {
			reason = "policy_error"
		}
		s.deny(w, audit.Event{Decision: "deny", Reason: reason, IssuerID: subject.IssuerID, Subject: subject.Subject, Audience: audience, Scope: config.JoinScopes(scopes), Action: action, ChainDepth: depth, Policies: decision.Reasons, Error: "access_denied"},
			http.StatusBadRequest, "access_denied", "policy denied the exchange")
		return
	}

	now := s.clock.Now().UTC()
	params := issue.Params{
		Issuer:     s.cfg.Issuer,
		Subject:    subject.Subject,
		Audience:   audience,
		ClientID:   s.cfg.ClientID,
		Scope:      config.JoinScopes(scopes),
		TTL:        s.cfg.AccessTokenTTL.Duration(),
		Now:        now,
		SubjectExp: subject.ExpiresAt,
		Act:        issuedAct,
	}
	if actor != nil {
		params.ActorExp = actor.ExpiresAt
	}
	raw, jti, ttl, err := issue.Mint(s.keys.Active(), params)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not mint token")
		return
	}
	ev := audit.Event{
		Decision:   "allow",
		Reason:     "issued",
		IssuerID:   subject.IssuerID,
		Subject:    subject.Subject,
		Audience:   audience,
		Scope:      config.JoinScopes(scopes),
		Action:     action,
		ChainDepth: depth,
		IssuedJTI:  jti,
		Policies:   decision.Reasons,
	}
	if actor != nil {
		ev.ActorID = actor.IssuerID
		ev.Actor = actor.Subject
	}
	s.audit.Record(ev)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":      raw,
		"issued_token_type": tokenTypeAccess,
		"token_type":        "Bearer",
		"expires_in":        int(ttl.Seconds()),
		"scope":             config.JoinScopes(scopes),
	})
}

func (s *Server) deny(w http.ResponseWriter, ev audit.Event, status int, code, desc string) {
	s.audit.Record(ev)
	writeOAuthError(w, status, code, desc)
}

func requestedScopes(raw string, aud *config.Audience) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return append([]string{}, aud.DefaultScopes...), nil
	}
	fields := strings.Fields(raw)
	seen := map[string]struct{}{}
	out := make([]string, 0, len(fields))
	for _, s := range fields {
		if _, ok := seen[s]; ok {
			continue
		}
		if !contains(aud.Scopes, s) {
			return nil, fmt.Errorf("scope not in catalog")
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty scope")
	}
	return out, nil
}

func (s *Server) adminAuthorized(r *http.Request) bool {
	if s.adminTok == "" {
		return false
	}
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	got := sha256.Sum256([]byte(strings.TrimSpace(h[len(prefix):])))
	want := sha256.Sum256([]byte(s.adminTok))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func (s *Server) allow(ip string) bool {
	now := s.clock.Now()
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	b := s.limits[ip]
	if b == nil {
		if len(s.limits) > 4096 {
			return false
		}
		b = &bucket{tokens: 30, last: now}
		s.limits[ip] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * 10
	if b.tokens > 30 {
		b.tokens = 30
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func readForm(w http.ResponseWriter, r *http.Request) (mapForm, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	ct := r.Header.Get("Content-Type")
	if ct == "" || !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return nil, errors.New("unsupported content type")
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return mapForm(r.PostForm), nil
}

type mapForm map[string][]string

func (m mapForm) Get(k string) string {
	vs := m[k]
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func allScopes(cfg *config.Config) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, a := range cfg.Audiences {
		for _, s := range a.Scopes {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
