package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testState(provider, ret string) string {
	return signState(loginState{Provider: provider, Return: ret, Nonce: HashNonce("n"), Exp: time.Now().Add(time.Minute).Unix()})
}

func TestState_RoundtripForgedExpired(t *testing.T) {
	now := time.Now()
	good := testState("google", "https://dudenest.com/app?foo=bar")
	if s, ok := verifyState(good, now); !ok || s.Provider != "google" || s.Return != "https://dudenest.com/app?foo=bar" { t.Errorf("roundtrip: %+v %v", s, ok) }
	if s, ok := verifyState(testState("google", ""), now); !ok || s.Return != appURL { t.Errorf("empty return: %+v %v", s, ok) }
	if s, ok := verifyState(testState("google", "https://evil.example"), now); !ok || s.Return != appURL { t.Errorf("foreign return: %+v %v", s, ok) }
	if _, ok := verifyState(good, now.Add(time.Hour)); ok { t.Error("expired state accepted") }
	payload, sig, _ := strings.Cut(good, ".")
	for _, bad := range []string{"", ".", payload, "A" + payload + "." + sig, payload + "." + sig + "x", payload + "." + sign(payload), "not-valid!!!"} {
		if _, ok := verifyState(bad, now); ok { t.Errorf("accepted %q", bad) }
	}
}

// fakeProvider points all provider URLs at one test server and counts the requests it gets.
func fakeProvider(t *testing.T, tokenStatus int, token string, userStatus int, user string) *int {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		status, body := tokenStatus, token
		if r.URL.Path == "/user" { status, body = userStatus, user }
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	old := []string{googleTokenURL, googleUserURL, githubTokenURL, githubUserURL}
	googleTokenURL, githubTokenURL, googleUserURL, githubUserURL = srv.URL+"/token", srv.URL+"/token", srv.URL+"/user", srv.URL+"/user"
	t.Cleanup(func() { srv.Close(); googleTokenURL, googleUserURL, githubTokenURL, githubUserURL = old[0], old[1], old[2], old[3] })
	return &calls
}

func callback(h http.HandlerFunc, state, extra, cookie string) *url.URL {
	req := httptest.NewRequest("GET", "/auth/callback/x?state="+url.QueryEscape(state)+extra, nil)
	if cookie != "" { req.AddCookie(&http.Cookie{Name: loginCookie, Value: cookie}) }
	rr := httptest.NewRecorder()
	h(rr, req)
	u, _ := url.Parse(rr.Header().Get("Location"))
	return u
}

func TestCallback_NoSessionWithoutIdentity(t *testing.T) {
	const tok = `{"access_token":"t"}`
	cases := []struct {
		name, provider string
		h              http.HandlerFunc
		tokenStatus    int
		token          string
		userStatus     int
		user, reason   string
	}{
		{"google bad code", "google", callbackGoogle, 400, `{"error":"invalid_grant"}`, 401, `{}`, "exchange_failed"},
		{"google empty token", "google", callbackGoogle, 200, `{}`, 200, `{"id":"1","email":"a@b.c"}`, "exchange_failed"},
		{"google userinfo 401", "google", callbackGoogle, 200, tok, 401, `{"error":{}}`, "no_identity"},
		{"google no id", "google", callbackGoogle, 200, tok, 200, `{"email":"a@b.c"}`, "no_identity"},
		{"github bad code", "github", callbackGitHub, 200, `{"error":"bad_verification_code"}`, 401, `{}`, "exchange_failed"},
		{"github user 401", "github", callbackGitHub, 200, tok, 401, `{"message":"Bad credentials"}`, "no_identity"},
		{"github no id", "github", callbackGitHub, 200, tok, 200, `{"login":"x"}`, "no_identity"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeProvider(t, c.tokenStatus, c.token, c.userStatus, c.user)
			q := callback(c.h, testState(c.provider, "https://dudenest.com"), "&code=c", "n").Query()
			if q.Get("token") != "" || q.Get("user") != "" || q.Get("error") != c.reason { t.Errorf("got %v", q) }
		})
	}
}

func TestCallback_ValidLogin(t *testing.T) {
	fakeProvider(t, 200, `{"access_token":"t"}`, 200, `{"id":"7","email":"a@b.c","name":"A"}`)
	c, err := ValidateJWT(callback(callbackGoogle, testState("google", "https://dudenest.com"), "&code=c", "n").Query().Get("token"))
	if err != nil || c.Sub != "google:7" || c.Email != "a@b.c" { t.Errorf("google: %+v %v", c, err) }
	fakeProvider(t, 200, `{"access_token":"t"}`, 200, `{"id":7,"login":"x"}`)
	c, err = ValidateJWT(callback(callbackGitHub, testState("github", "https://dudenest.com"), "&code=c", "n").Query().Get("token"))
	if err != nil || c.Sub != "github:7" || c.Email != "7+x@users.noreply.github.com" { t.Errorf("github: %+v %v", c, err) }
}

func TestCallback_RefusedBeforeExchange(t *testing.T) {
	calls := fakeProvider(t, 200, `{"access_token":"t"}`, 200, `{"id":"7","email":"a@b.c"}`)
	st := testState("google", "https://dudenest.com")
	for name, c := range map[string]struct{ state, extra, cookie, reason string }{
		"other browser":  {st, "&code=c", "", "session_expired"},
		"foreign cookie": {st, "&code=c", "m", "session_expired"},
		"other provider": {testState("github", "https://dudenest.com"), "&code=c", "n", "session_expired"},
		"unsigned state": {"e30", "&code=c", "n", "session_expired"},
		"user refused":   {st, "&error=access_denied", "n", "access_denied"},
		"no code":        {st, "", "n", "access_denied"},
	} {
		q := callback(callbackGoogle, c.state, c.extra, c.cookie).Query()
		if q.Get("token") != "" || q.Get("error") != c.reason { t.Errorf("%s: got %v", name, q) }
	}
	if *calls != 0 { t.Errorf("provider called %d times", *calls) }
}

func TestStart_BindsStateToCookie(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID", "id")
	rr := httptest.NewRecorder()
	startGoogle(rr, httptest.NewRequest("GET", "/auth/google?return_url=https://dudenest.com", nil))
	cs := rr.Result().Cookies()
	if len(cs) != 1 || cs[0].Name != loginCookie || !cs[0].HttpOnly || !cs[0].Secure || cs[0].Path != "/" || cs[0].SameSite != http.SameSiteLaxMode { t.Fatalf("cookies: %+v", cs) }
	u, _ := url.Parse(rr.Header().Get("Location"))
	st, ok := verifyState(u.Query().Get("state"), time.Now())
	if !ok || st.Nonce != HashNonce(cs[0].Value) || strings.Contains(u.String(), cs[0].Value) { t.Errorf("state %+v ok=%v", st, ok) }
}

func TestValidateJWT_RejectsEmptyIdentity(t *testing.T) {
	for sub, want := range map[string]bool{"": false, "google:": false, "github:": false, "github:0": false, "google:0123": true, "github:10": true, "x": true} {
		tok, _ := IssueJWT(Claims{Sub: sub})
		if _, err := ValidateJWT(tok); (err == nil) != want { t.Errorf("%q: err=%v, want ok=%v", sub, err, want) }
	}
}
