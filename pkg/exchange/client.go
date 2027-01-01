// Package exchange is a client helper for RFC 8693 token exchange.
package exchange

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeJWT       = "urn:ietf:params:oauth:token-type:jwt"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
)

// Client posts token exchange requests to TokenURL.
type Client struct {
	TokenURL   string
	HTTPClient *http.Client
}

// Request is one RFC 8693 exchange.
type Request struct {
	SubjectToken     string
	SubjectTokenType string
	ActorToken       string
	ActorTokenType   string
	Audience         string
	Scope            string
}

// Response is a successful exchange.
type Response struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in"`
	Scope           string `json:"scope"`
}

// Error is an OAuth error from the token endpoint.
type Error struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *Error) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

// Exchange posts req and returns the issued token.
func (c *Client) Exchange(ctx context.Context, req Request) (*Response, error) {
	if c.TokenURL == "" {
		return nil, fmt.Errorf("token URL is required")
	}
	if req.SubjectToken == "" {
		return nil, fmt.Errorf("subject token is required")
	}
	if req.SubjectTokenType == "" {
		req.SubjectTokenType = tokenTypeJWT
	}
	form := url.Values{}
	form.Set("grant_type", grantTokenExchange)
	form.Set("subject_token", req.SubjectToken)
	form.Set("subject_token_type", req.SubjectTokenType)
	form.Set("requested_token_type", tokenTypeAccess)
	if req.Audience != "" {
		form.Set("audience", req.Audience)
	}
	if req.Scope != "" {
		form.Set("scope", req.Scope)
	}
	if req.ActorToken != "" {
		form.Set("actor_token", req.ActorToken)
		if req.ActorTokenType == "" {
			req.ActorTokenType = tokenTypeJWT
		}
		form.Set("actor_token_type", req.ActorTokenType)
	}
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var oe Error
		_ = json.Unmarshal(body, &oe)
		oe.Status = resp.StatusCode
		if oe.Code == "" {
			oe.Code = "invalid_request"
		}
		return nil, &oe
	}
	var out Response
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	if out.AccessToken == "" {
		return nil, fmt.Errorf("empty access_token")
	}
	return &out, nil
}
