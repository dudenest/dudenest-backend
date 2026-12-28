package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The install config must never carry the session signing key, whichever env name it is set under.
func TestRelayInstallConfigHasNoSecret(t *testing.T) {
	const secret = "signing-key-for-test"
	t.Setenv("JWT_SECRET", secret)
	t.Setenv("DUDENEST_JWT_SECRET", secret)
	t.Setenv("HUB_URL", "https://hub.example.com")
	w := httptest.NewRecorder()
	handleRelayInstallConfig(w, httptest.NewRequest(http.MethodGet, "/api/v1/relay/install-config", nil))
	if w.Code != http.StatusOK { t.Fatalf("expected 200, got %d", w.Code) }
	if body := w.Body.String(); strings.Contains(body, secret) || strings.Contains(strings.ToLower(body), "jwt_secret") {
		t.Error("install config exposes the JWT secret")
	}
	var resp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil { t.Fatal(err) }
	if resp["hub_url"] != "https://hub.example.com" || !strings.Contains(resp["install_cmd"], "HUB_URL=https://hub.example.com") {
		t.Errorf("unexpected config: %v", resp)
	}
}
