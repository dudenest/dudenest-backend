package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Native app sign-in (Android/iOS), RFC 8252 + RFC 7636 (PKCE).
// A custom URL scheme can be claimed by any app on the device, so the session JWT must never travel
// in that redirect. The app sends code_challenge=S256(verifier) and gets back a 60 s single-purpose
// code; only the holder of the verifier can trade it for the JWT at POST /auth/native/exchange.

// NativeScheme is the application id of the mobile app, used as its private-use URL scheme.
const NativeScheme = "com.dudenest.app"

const nativeCodeTTL = 60 * time.Second

var challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // base64url(SHA-256), no padding

// IsNativeReturn reports whether ret points back into the mobile app.
func IsNativeReturn(ret string) bool {
	u, err := url.Parse(ret)
	return err == nil && u.Scheme == NativeScheme
}

// AllowedReturn reports whether a post-OAuth redirect to ret is safe: our own web origins, the mobile
// app, or a loopback origin (local development). Hosts are compared exactly, never by prefix.
func AllowedReturn(ret, appURL string) bool {
	u, err := url.Parse(ret)
	if err != nil || u.User != nil { return false }
	if u.Scheme == NativeScheme { return true }
	if u.Scheme == "http" { return u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" }
	if u.Scheme != "https" { return false }
	app, err := url.Parse(appURL)
	return u.Host == "dudenest.com" || u.Host == "app.dudenest.com" || (err == nil && app.Host != "" && u.Host == app.Host)
}

// startParams validates return_url and code_challenge of a sign-in request and writes 400 when invalid.
func startParams(w http.ResponseWriter, r *http.Request) (returnURL, challenge string, ok bool) {
	returnURL, challenge = r.URL.Query().Get("return_url"), r.URL.Query().Get("code_challenge")
	if returnURL != "" && !AllowedReturn(returnURL, appURL) {
		http.Error(w, "return_url not allowed", http.StatusBadRequest)
		return "", "", false
	}
	if IsNativeReturn(returnURL) && !challengeRe.MatchString(challenge) {
		http.Error(w, "code_challenge (S256) required", http.StatusBadRequest)
		return "", "", false
	}
	return returnURL, challenge, true
}

// nativeCode is the signed payload of a one-time code. It is domain-separated from session JWTs, so
// neither can be used in place of the other.
type nativeCode struct {
	Claims    Claims `json:"c"`
	Challenge string `json:"h"`
	Exp       int64  `json:"x"`
}

func signNativeCode(payload string) string { return sign("native-code." + payload) }

func issueNativeCode(c Claims, challenge string, now time.Time) (string, error) {
	raw, err := json.Marshal(nativeCode{Claims: c, Challenge: challenge, Exp: now.Add(nativeCodeTTL).Unix()})
	if err != nil { return "", err }
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + signNativeCode(payload), nil
}

func redeemNativeCode(code, verifier string, now time.Time) (*Claims, bool) {
	payload, sig, found := strings.Cut(code, ".")
	if !found || subtle.ConstantTimeCompare([]byte(sig), []byte(signNativeCode(payload))) != 1 { return nil, false }
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil { return nil, false }
	var nc nativeCode
	if json.Unmarshal(raw, &nc) != nil || now.Unix() > nc.Exp { return nil, false }
	sum := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(nc.Challenge)) != 1 { return nil, false }
	return &nc.Claims, true
}

// userPayload is the public user object the client stores next to its token.
func userPayload(c Claims) map[string]string {
	return map[string]string{"id": c.Sub, "email": c.Email, "name": c.Name, "avatar_url": c.Avatar, "provider": c.Provider}
}

// handleNativeExchange: POST /auth/native/exchange {code, code_verifier} → {token, user}.
func handleNativeExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Error(w, "POST only", http.StatusMethodNotAllowed); return }
	var in struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil { http.Error(w, "bad request", http.StatusBadRequest); return }
	c, ok := redeemNativeCode(in.Code, in.Verifier, time.Now())
	if !ok { http.Error(w, "invalid or expired code", http.StatusUnauthorized); return }
	token, err := IssueJWT(*c)
	if err != nil { http.Error(w, "jwt error", http.StatusInternalServerError); return }
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "user": userPayload(*c)})
}
