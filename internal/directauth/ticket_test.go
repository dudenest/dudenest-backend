package directauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/dudenest/dudenest-backend/internal/auth"
)

func TestConnectTicket(t *testing.T) {
	h := newTestHandler(t, newFakeStore())
	now := time.Now()
	tk := h.signTicket("google:1", now)
	if sub, ok := h.verifyTicket(tk, now); !ok || sub != "google:1" {
		t.Fatalf("verify: %q %v", sub, ok)
	}
	for name, bad := range map[string]string{"tampered": tk + "x", "empty": "", "state": h.signState("google:1", "google", "", "n"), "jwt": googleJWT(t, "google:1")} {
		if _, ok := h.verifyTicket(bad, now); ok {
			t.Errorf("%s accepted as ticket", name)
		}
	}
	if _, ok := h.verifyTicket(tk, now.Add(connectTicketTTL+2*time.Second)); ok {
		t.Error("expired ticket accepted")
	}
	if _, ok := h.verifyState(tk); ok {
		t.Error("ticket accepted as state")
	}
}

func TestConnectTicketEndpoint(t *testing.T) {
	h := newTestHandler(t, newFakeStore())
	w := httptest.NewRecorder()
	h.ConnectTicket(w, httptest.NewRequest("POST", "/api/v1/direct/connect-ticket", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no JWT → 401, got %d", w.Code)
	}
	r := httptest.NewRequest("POST", "/api/v1/direct/connect-ticket", nil)
	r.Header.Set("Authorization", "Bearer "+googleJWT(t, "u1"))
	w = httptest.NewRecorder()
	h.ConnectTicket(w, r)
	var body struct{ Ticket string }
	if json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("bad response %d %s", w.Code, w.Body.String())
	}
	if sub, ok := h.verifyTicket(body.Ticket, time.Now()); !ok || sub != "u1" {
		t.Fatalf("ticket for %q ok=%v", sub, ok)
	}
}

// Pełny przepływ: bilet → start (ciasteczko + state) → callback. Bez ciasteczka lub z cudzym konto nie powstaje.
func TestConnectBoundToBrowser(t *testing.T) {
	mockGoogle(t, "refresh-xyz", "me@gmail.com", false)
	store := newFakeStore()
	h := newTestHandler(t, store)
	start := func() (string, *http.Cookie) {
		w := httptest.NewRecorder()
		h.Start("google")(w, httptest.NewRequest("GET", "/auth/google/connect?ticket="+h.signTicket("u1", time.Now()), nil))
		if w.Code != http.StatusFound || len(w.Result().Cookies()) != 1 {
			t.Fatalf("start: %d cookies=%v", w.Code, w.Result().Cookies())
		}
		loc, _ := url.Parse(w.Header().Get("Location"))
		return loc.Query().Get("state"), w.Result().Cookies()[0]
	}
	callback := func(state string, c *http.Cookie) int {
		r := httptest.NewRequest("GET", "/auth/callback/google/drive?code=C&state="+url.QueryEscape(state), nil)
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.Callback("google")(w, r)
		return w.Code
	}
	state, own := start()
	_, other := start()
	if !own.HttpOnly || !own.Secure || own.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie flags: %+v", own)
	}
	if c := callback(state, nil); c != http.StatusBadRequest {
		t.Errorf("no cookie → 400, got %d", c)
	}
	if c := callback(state, other); c != http.StatusBadRequest {
		t.Errorf("other browser → 400, got %d", c)
	}
	if len(store.accounts) != 0 {
		t.Fatal("account stored for a foreign browser")
	}
	if c := callback(state, own); c != http.StatusFound || store.accounts["google:me@gmail.com"].UserID != "u1" {
		t.Errorf("own browser → 302 + account, got %d", c)
	}
}

func TestStartConnectBadTicket(t *testing.T) {
	h := newTestHandler(t, newFakeStore())
	w := httptest.NewRecorder()
	h.Start("google")(w, httptest.NewRequest("GET", "/auth/google/connect?ticket=x.y", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("got %d", w.Code)
	}
}

func TestConnect_RefusesSessionTokenInURL(t *testing.T) {
	h := newTestHandler(t, newFakeStore())
	w := httptest.NewRecorder()
	h.Start("google")(w, httptest.NewRequest("GET", "/auth/google/drive?token="+googleJWT(t, "google:1"), nil))
	if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Errorf("got %d, cookies %v", w.Code, w.Result().Cookies())
	}
}

func TestDemoSession_CannotChangeAccounts(t *testing.T) {
	h := newTestHandler(t, newFakeStore())
	tok, _ := auth.IssueJWT(auth.Claims{Sub: "google:1", Demo: true})
	for name, c := range map[string]struct {
		method, target string
		fn             http.HandlerFunc
	}{
		"ticket":  {"POST", "/api/v1/direct/connect-ticket", h.ConnectTicket},
		"delete":  {"DELETE", "/api/v1/direct/accounts/x", h.DeleteAccount},
	} {
		req := httptest.NewRequest(c.method, c.target, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rr := httptest.NewRecorder()
		c.fn(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", name, rr.Code)
		}
	}
}
