// Package redact removes episki credentials from text before it is logged or
// printed. Sensor secrets start with "eps_", enrollment tokens with "epe_",
// deployment keys with "epd_" and browser-approval device codes with "epc_";
// anything that looks like one is replaced, wherever it appears.
package redact

import (
	"log/slog"
	"regexp"
)

// credentialRE matches an eps_/epe_/epd_/epc_ credential (or a fragment of
// one) at a word boundary. Secrets are base64url, so the body is [A-Za-z0-9_-].
var credentialRE = regexp.MustCompile(`\b(eps|epe|epd|epc)_[A-Za-z0-9_\-]*`)

// String returns s with every credential replaced by "<prefix>_[REDACTED]".
func String(s string) string {
	return credentialRE.ReplaceAllString(s, "${1}_[REDACTED]")
}

// Hint is a safe way to tell credentials apart: the prefix and last four
// characters, the same hint the episki admin UI shows.
func Hint(secret string) string {
	if len(secret) < 8 {
		return "[REDACTED]"
	}
	return secret[:4] + "…" + secret[len(secret)-4:]
}

// ReplaceAttr is a slog.HandlerOptions.ReplaceAttr that redacts string values,
// errors and anything with a String method.
func ReplaceAttr(_ []string, a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, String(v.String()))
	case slog.KindAny:
		switch x := v.Any().(type) {
		case error:
			return slog.String(a.Key, String(x.Error()))
		case interface{ String() string }:
			return slog.String(a.Key, String(x.String()))
		}
	}
	return a
}
