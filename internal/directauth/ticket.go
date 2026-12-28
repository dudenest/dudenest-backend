package directauth

import (
	"crypto/hmac"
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
	if claims.Demo {
		demoForbidden(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ticket": h.signTicket(claims.Sub, time.Now()), "expires_in": int(connectTicketTTL.Seconds())})
}

// Sesja demo jest wspólna dla wszystkich odwiedzających: podłączone konto zobaczyłby każdy, a usunąć mógłby ktokolwiek.
func demoForbidden(w http.ResponseWriter) { http.Error(w, "not available in demo", http.StatusForbidden) }
