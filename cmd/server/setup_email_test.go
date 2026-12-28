package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dudenest/dudenest-backend/internal/auth"
	"github.com/dudenest/dudenest-backend/internal/email"
)

func TestRelaySetupEmail_OnlyOwnAddress(t *testing.T) {
	h := makeRelaySetupEmail(&email.Client{}) // every case is refused before anything is sent
	for name, c := range map[string]struct {
		claims auth.Claims
		body   string
		want   int
	}{
		"demo session":   {auth.Claims{Sub: "google:1", Email: "demo@dudenest.com", Demo: true}, `{"mnemonic":"a b"}`, http.StatusForbidden},
		"other address":  {auth.Claims{Sub: "google:1", Email: "a@b.c"}, `{"email":"x@y.z","mnemonic":"a b"}`, http.StatusForbidden},
		"own, no words":  {auth.Claims{Sub: "google:1", Email: "a@b.c"}, `{"email":"A@b.c"}`, http.StatusBadRequest},
		"no own address": {auth.Claims{Sub: "google:1"}, `{"mnemonic":"a b"}`, http.StatusBadRequest},
	} {
		tok, _ := auth.IssueJWT(c.claims)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/relay/setup-email", strings.NewReader(c.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rr := httptest.NewRecorder()
		h(rr, req)
		if rr.Code != c.want { t.Errorf("%s: got %d, want %d (%s)", name, rr.Code, c.want, rr.Body) }
	}
}
