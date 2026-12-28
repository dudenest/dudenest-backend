package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"time"
)

// Browser binding for OAuth flows: the start page stores a random HttpOnly cookie and puts only its hash in
// the signed state. A callback opened in any other browser has no matching cookie and is refused, so nobody
// can finish a flow they did not start. SameSite=Lax lets the cookie through on the provider's GET redirect.

// BindBrowser sets the cookie and returns the hash to embed in state.
func BindBrowser(w http.ResponseWriter, cookie string, ttl time.Duration) (hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil { return "", err }
	nonce := base64.RawURLEncoding.EncodeToString(b)
	setBindCookie(w, cookie, nonce, int(ttl.Seconds()))
	return HashNonce(nonce), nil
}

// SameBrowser reports whether r carries the cookie whose hash was embedded in state.
func SameBrowser(r *http.Request, cookie, hash string) bool {
	c, err := r.Cookie(cookie)
	return err == nil && hash != "" && subtle.ConstantTimeCompare([]byte(HashNonce(c.Value)), []byte(hash)) == 1
}

// UnbindBrowser drops the cookie once the flow ends.
func UnbindBrowser(w http.ResponseWriter, cookie string) { setBindCookie(w, cookie, "", -1) }

// HashNonce is the form of the cookie value that is stored in state.
func HashNonce(n string) string {
	sum := sha256.Sum256([]byte(n))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func setBindCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
