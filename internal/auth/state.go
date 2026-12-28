package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	loginCookie   = "__Host-dn_login"
	loginStateTTL = 15 * time.Minute
)

// loginState travels through the provider and back. It is signed and bound to the browser that started the login.
type loginState struct {
	Provider  string `json:"p"`
	Return    string `json:"r"`
	Challenge string `json:"c,omitempty"`
	Nonce     string `json:"n"`
	Exp       int64  `json:"x"`
}

func signState(s loginState) string {
	raw, _ := json.Marshal(s)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + sign("login-state."+payload)
}

func verifyState(state string, now time.Time) (loginState, bool) {
	payload, sig, found := strings.Cut(state, ".")
	if !found || subtle.ConstantTimeCompare([]byte(sig), []byte(sign("login-state."+payload))) != 1 { return loginState{}, false }
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil { return loginState{}, false }
	var s loginState
	if json.Unmarshal(raw, &s) != nil || now.Unix() > s.Exp { return loginState{}, false }
	if s.Return == "" || !AllowedReturn(s.Return, appURL) { s.Return = appURL }
	return s, true
}

// beginLogin validates the start request and returns the state for the provider. On failure it has already responded.
func beginLogin(w http.ResponseWriter, r *http.Request, provider string) (state string, ok bool) {
	returnURL, challenge, ok := startParams(w, r)
	if !ok { return "", false }
	hash, err := BindBrowser(w, loginCookie, loginStateTTL)
	if err != nil { http.Error(w, "nonce error", http.StatusInternalServerError); return "", false }
	return signState(loginState{Provider: provider, Return: returnURL, Challenge: challenge, Nonce: hash, Exp: time.Now().Add(loginStateTTL).Unix()}), true
}

// acceptCallback checks state, browser and code. On failure it sends the user back to the app without a session.
func acceptCallback(w http.ResponseWriter, r *http.Request, provider string) (s loginState, code string, ok bool) {
	q := r.URL.Query()
	s, valid := verifyState(q.Get("state"), time.Now())
	if !valid || s.Provider != provider || !SameBrowser(r, loginCookie, s.Nonce) {
		loginFailed(w, r, appURL, "session_expired")
		return s, "", false
	}
	UnbindBrowser(w, loginCookie)
	if code = q.Get("code"); code == "" || q.Get("error") != "" {
		loginFailed(w, r, s.Return, "access_denied")
		return s, "", false
	}
	return s, code, true
}

// loginFailed returns to the app with ?error=<reason> and no token.
func loginFailed(w http.ResponseWriter, r *http.Request, returnURL, reason string) {
	sep := "?"
	if strings.Contains(returnURL, "?") { sep = "&" }
	http.Redirect(w, r, returnURL+sep+"error="+url.QueryEscape(reason), http.StatusFound)
}
