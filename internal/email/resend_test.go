package email

import (
	"strings"
	"testing"
)

func TestRelayMnemonicMail_EscapesInput(t *testing.T) {
	_, h, text := relayMnemonicMail(`<a href="https://evil.example">x</a>`, "one <img> three")
	if strings.Contains(h, `<a href="https://evil.example"`) || strings.Contains(h, "<img>") { t.Error("request values rendered as HTML") }
	if !strings.Contains(h, "&lt;img&gt;") || !strings.Contains(text, "one <img> three") { t.Error("words missing from the message") }
}
