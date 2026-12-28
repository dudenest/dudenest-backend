package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" // RFC 7636 appendix B

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestAllowedReturn(t *testing.T) {
	cases := map[string]bool{
		"https://dudenest.com":              true,
		"https://dudenest.com/x?a=1":        true,
		"https://app.dudenest.com/":         true,
		"com.dudenest.app://auth":           true,
		"http://localhost:8787/":            true,
		"http://127.0.0.1:5000":             true,
		"https://dudenest.com.evil.example": false,
		"https://dudenest.com@evil.example": false,
		"https://evil.example/dudenest.com": false,
		"http://dudenest.com":               false,
		"//evil.example":                    false,
		"javascript:alert(1)":               false,
		"com.evil.app://auth":               false,
		"/relative":                         false,
	}
	for ret, want := range cases {
		if got := AllowedReturn(ret, "https://dudenest.com"); got != want { t.Errorf("AllowedReturn(%q) = %v, want %v", ret, got, want) }
	}
}

func TestStart_RejectsForeignReturnURL(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID", "id")
	t.Setenv("GITHUB_CLIENT_ID", "id")
	t.Setenv("APPLE_CLIENT_ID", "id")
	for name, h := range map[string]http.HandlerFunc{"google": startGoogle, "github": startGitHub, "apple": startApple} {
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest("GET", "/auth/"+name+"?return_url=https://evil.example", nil))
		if rr.Code != http.StatusBadRequest { t.Errorf("%s: got %d, want 400", name, rr.Code) }
	}
}

func TestStart_NativeRequiresChallenge(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID", "id")
	base := "/auth/google?return_url=" + url.QueryEscape("com.dudenest.app://auth")
	for q, want := range map[string]int{"": 400, "&code_challenge=short": 400, "&code_challenge=" + s256(testVerifier): 302} {
		rr := httptest.NewRecorder()
		startGoogle(rr, httptest.NewRequest("GET", base+q, nil))
		if rr.Code != want { t.Errorf("%q: got %d, want %d", q, rr.Code, want) }
	}
}

func TestDecodeState_ForgedReturnFallsBackToApp(t *testing.T) {
	if _, ret, _ := decodeState(encodeState("google", "https://evil.example", "")); ret != appURL { t.Errorf("got %q, want %q", ret, appURL) }
}

func TestCallbackRedirect_NativeCarriesCodeNotToken(t *testing.T) {
	rr := httptest.NewRecorder()
	callbackRedirect(rr, httptest.NewRequest("GET", "/", nil), "com.dudenest.app://auth", s256(testVerifier), Claims{Sub: "google:1", Email: "a@b.c", Provider: "google"})
	loc := rr.Header().Get("Location")
	if !strings.HasPrefix(loc, "com.dudenest.app://auth?code=") || strings.Contains(loc, "token=") { t.Fatalf("unexpected redirect %q", loc) }
	u, _ := url.Parse(loc)
	code := u.Query().Get("code")
	if _, err := ValidateJWT(code); err == nil { t.Fatal("one-time code must not work as a session token") }
	body := func(v string) *strings.Reader { b, _ := json.Marshal(map[string]string{"code": code, "code_verifier": v}); return strings.NewReader(string(b)) }
	bad := httptest.NewRecorder()
	handleNativeExchange(bad, httptest.NewRequest("POST", "/auth/native/exchange", body("wrong")))
	if bad.Code != http.StatusUnauthorized { t.Errorf("wrong verifier: got %d, want 401", bad.Code) }
	ok := httptest.NewRecorder()
	handleNativeExchange(ok, httptest.NewRequest("POST", "/auth/native/exchange", body(testVerifier)))
	var out struct{ Token string; User map[string]string }
	if ok.Code != http.StatusOK || json.Unmarshal(ok.Body.Bytes(), &out) != nil { t.Fatalf("exchange: %d %s", ok.Code, ok.Body) }
	c, err := ValidateJWT(out.Token)
	if err != nil || c.Sub != "google:1" || out.User["email"] != "a@b.c" { t.Errorf("claims=%+v user=%v err=%v", c, out.User, err) }
}

func TestCallbackRedirect_WebUnchanged(t *testing.T) {
	rr := httptest.NewRecorder()
	callbackRedirect(rr, httptest.NewRequest("GET", "/", nil), "https://dudenest.com", "", Claims{Sub: "google:1"})
	if loc := rr.Header().Get("Location"); !strings.HasPrefix(loc, "https://dudenest.com?token=") || !strings.Contains(loc, "&user=") { t.Errorf("got %q", loc) }
}

func TestRedeemNativeCode_ExpiredTamperedOrSessionToken(t *testing.T) {
	now := time.Now()
	code, _ := issueNativeCode(Claims{Sub: "x"}, s256(testVerifier), now)
	if _, ok := redeemNativeCode(code, testVerifier, now.Add(2*time.Minute)); ok { t.Error("expired code accepted") }
	if _, ok := redeemNativeCode("A"+code, testVerifier, now); ok { t.Error("tampered code accepted") }
	jwt, _ := IssueJWT(Claims{Sub: "x"})
	if _, ok := redeemNativeCode(jwt, testVerifier, now); ok { t.Error("session token accepted as code") }
}
