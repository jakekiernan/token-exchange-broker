package exchange

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExchangeSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("grant_type") != grantTokenExchange {
			t.Fatalf("grant %s", r.Form.Get("grant_type"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok", "issued_token_type": tokenTypeAccess,
			"token_type": "Bearer", "expires_in": 300, "scope": "orders:read",
		})
	}))
	t.Cleanup(srv.Close)
	c := &Client{TokenURL: srv.URL}
	out, err := c.Exchange(context.Background(), Request{SubjectToken: "sub", Audience: "api://orders"})
	if err != nil {
		t.Fatal(err)
	}
	if out.AccessToken != "tok" {
		t.Fatalf("%+v", out)
	}
}

func TestExchangeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "nope"})
	}))
	t.Cleanup(srv.Close)
	c := &Client{TokenURL: srv.URL}
	_, err := c.Exchange(context.Background(), Request{SubjectToken: "sub"})
	if err == nil {
		t.Fatal("error response accepted")
	}
}
