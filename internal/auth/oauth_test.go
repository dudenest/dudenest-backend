package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegisterRoutes_AllEndpointsExist(t *testing.T) {
	mux := http.NewServeMux()
	RegisterRoutes(mux)
	routes := []string{
		"/auth/google",
		"/auth/github",
		"/auth/apple",
		"/auth/callback/google",
		"/auth/callback/github",
		"/auth/native/exchange",
	}
	for _, route := range routes {
		req := httptest.NewRequest("GET", route, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code == http.StatusNotFound {
			t.Errorf("route %s: got 404 (not registered)", route)
		}
	}
}

func TestStartGoogle_NoClientID(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID", "") // ensure not configured
	req := httptest.NewRequest("GET", "/auth/google", nil)
	rr := httptest.NewRecorder()
	startGoogle(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when GOOGLE_CLIENT_ID not set, got %d", rr.Code)
	}
}

func TestStartGitHub_NoClientID(t *testing.T) {
	t.Setenv("GITHUB_CLIENT_ID", "")
	req := httptest.NewRequest("GET", "/auth/github", nil)
	rr := httptest.NewRecorder()
	startGitHub(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when GITHUB_CLIENT_ID not set, got %d", rr.Code)
	}
}

func TestStartApple_NoClientID(t *testing.T) {
	t.Setenv("APPLE_CLIENT_ID", "")
	req := httptest.NewRequest("GET", "/auth/apple", nil)
	rr := httptest.NewRecorder()
	startApple(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when APPLE_CLIENT_ID not set, got %d", rr.Code)
	}
}

func TestStartGoogle_WithClientID(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID", "test-client-id")
	req := httptest.NewRequest("GET", "/auth/google?return_url=https://dudenest.com", nil)
	rr := httptest.NewRecorder()
	startGoogle(rr, req)
	if rr.Code != http.StatusFound {
		t.Errorf("expected 302 redirect, got %d", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if loc == "" { t.Error("expected Location header") }
	if !strings.Contains(loc, "prompt=select_account") {
		t.Errorf("expected prompt=select_account (wymuszony wybór konta Google), got: %s", loc)
	}
}
