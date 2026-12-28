package directauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// Bilet podłączenia: jednocelowy, ważny 60 s zamiennik JWT w adresie strony startowej zgody. Adres trafia
// do logów proxy i historii przeglądarki, więc 30-dniowy JWT nie może się w nim znaleźć.
const connectTicketTTL = 60 * time.Second

// connectCookie wiąże zgodę z przeglądarką, w której ją rozpoczęto: callback z cudzym state jest odrzucany.
const connectCookie = "__Host-dn_connect"

type connectTicket struct {
	Sub string `json:"s"`
	Exp int64  `json:"x"`
}

// Prefiks oddziela bilety od state: podpis jednego nie pasuje do drugiego.
func (h *Handler) signTicket(sub string, now time.Time) string {
	raw, _ := json.Marshal(connectTicket{Sub: sub, Exp: now.Add(connectTicketTTL).Unix()})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + h.hmac("connect-ticket."+payload)
}

func (h *Handler) verifyTicket(s string, now time.Time) (sub string, ok bool) {
	payload, sig, found := strings.Cut(s, ".")
	if !found || !hmac.Equal([]byte(h.hmac("connect-ticket."+payload)), []byte(sig)) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", false
	}
	var t connectTicket
	if json.Unmarshal(raw, &t) != nil || t.Sub == "" || now.Unix() > t.Exp {
		return "", false
	}
	return t.Sub, true
}

// ConnectTicket: POST /api/v1/direct/connect-ticket (Bearer JWT) → {ticket, expires_in}.
func (h *Handler) ConnectTicket(w http.ResponseWriter, r *http.Request) {
	claims := bearer(r)
	if claims == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ticket": h.signTicket(claims.Sub, time.Now()), "expires_in": int(connectTicketTTL.Seconds())})
}

func newNonce() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func nonceHash(n string) string {
	sum := sha256.Sum256([]byte(n))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SameSite=Lax: ciasteczko wraca przy przekierowaniu GET od providera, ale nie przy żądaniach z obcych stron.
func setConnectCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: connectCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func sameBrowser(r *http.Request, st stateData) bool {
	c, err := r.Cookie(connectCookie)
	return err == nil && st.Nonce != "" && hmac.Equal([]byte(nonceHash(c.Value)), []byte(st.Nonce))
}
