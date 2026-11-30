package redact

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const secret = "eps_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd"
const token = "epe_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd"

func TestString(t *testing.T) {
	cases := map[string]string{
		"Bearer " + secret:            "Bearer eps_[REDACTED]",
		"token=" + token + "&x=1":     "token=epe_[REDACTED]&x=1",
		`{"secret":"` + secret + `"}`: `{"secret":"eps_[REDACTED]"}`,
		"key " + "epd_" + token[4:]:   "key epd_[REDACTED]",
		"code=" + "epc_" + token[4:]:  "code=epc_[REDACTED]",
		"nothing here":                "nothing here",
		"keeps_eps_ inside words":     "keeps_eps_ inside words",
	}
	for in, want := range cases {
		if got := String(in); got != want {
			t.Errorf("String(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHint(t *testing.T) {
	if got := Hint(secret); got != "eps_…abcd" {
		t.Fatalf("Hint = %q", got)
	}
	if got := Hint("short"); got != "[REDACTED]" {
		t.Fatalf("Hint(short) = %q", got)
	}
}

func TestLoggerRedactsMessageAttrsAndErrors(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, ParseLevel("debug"), true)
	log.Info("enrolling with "+token, "secret", secret, "err", errors.New("401 for "+secret))
	log.With("auth", "Bearer "+secret).Warn("x")
	out := buf.String()
	if strings.Contains(out, secret[5:]) || strings.Contains(out, token[5:]) {
		t.Fatalf("credential leaked into log: %s", out)
	}
	if !strings.Contains(out, "eps_[REDACTED]") || !strings.Contains(out, "epe_[REDACTED]") {
		t.Fatalf("expected redaction markers: %s", out)
	}
}
