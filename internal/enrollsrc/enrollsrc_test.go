package enrollsrc

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/config"
)

var (
	key   = "epd_" + strings.Repeat("K", 43)
	token = "epe_" + strings.Repeat("T", 43)
)

// sources is a Sources with nothing configured but stateDir.
func sources(t *testing.T, env map[string]string) Sources {
	t.Helper()
	return Sources{
		StateDir:     t.TempDir(),
		Getenv:       func(k string) string { return env[k] },
		ManagedPrefs: "-",
		Registry:     func() (Key, bool, error) { return Key{}, false, nil },
	}
}

func writeEnrollFile(t *testing.T, dir, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, FileName)
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	secureTestFile(t, p)
	return p
}

func TestNothingConfigured(t *testing.T) {
	s := sources(t, nil)
	if _, err := s.Resolve(); !errors.Is(err, ErrNone) {
		t.Fatalf("Resolve = %v, want ErrNone", err)
	}
	if got := s.Describe(); got != "none" {
		t.Fatalf("Describe = %q", got)
	}
}

func TestEnrollFile(t *testing.T) {
	s := sources(t, nil)
	writeEnrollFile(t, s.StateDir, `{"deployment_key":" `+key+` ","server":"https://staging.example.com"}`, 0o600)
	k, err := s.Resolve()
	if err != nil || k.Token != key || k.Server != "https://staging.example.com" || !strings.Contains(k.Source, FileName) {
		t.Fatalf("k=%+v err=%v", k, err)
	}
	if d := s.Describe(); strings.Contains(d, key) || !strings.Contains(d, FileName) {
		t.Fatalf("Describe = %q", d)
	}
}

func TestEnrollFileRefusals(t *testing.T) {
	cases := map[string]string{
		"malformed key":    `{"deployment_key":"epd_short"}`,
		"sensor secret":    `{"deployment_key":"eps_` + strings.Repeat("A", 43) + `"}`,
		"no key":           `{"server":"https://a.example.com"}`,
		"unknown field":    `{"deployment_key":"` + key + `","extra":1}`,
		"http server":      `{"deployment_key":"` + key + `","server":"http://a.example.com"}`,
		"server with path": `{"deployment_key":"` + key + `","server":"https://a.example.com/x"}`,
		"not json":         `epd_`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			s := sources(t, map[string]string{config.EnvEnrollToken: token})
			writeEnrollFile(t, s.StateDir, body, 0o600)
			// A broken file is an error, never a fall-through to the env token.
			if k, err := s.Resolve(); err == nil {
				t.Fatalf("accepted: %+v", k)
			} else if strings.Contains(err.Error(), key) {
				t.Fatalf("error leaks the key: %v", err)
			}
		})
	}
}

func TestEnrollFileReadableByOthersIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits; Windows checks the DACL")
	}
	s := sources(t, nil)
	writeEnrollFile(t, s.StateDir, `{"deployment_key":"`+key+`"}`, 0o644)
	if _, err := s.Resolve(); err == nil || !strings.Contains(err.Error(), "want 0600") {
		t.Fatalf("Resolve = %v", err)
	}
}

func TestInsecureLocalhostOnlyForLoopback(t *testing.T) {
	s := sources(t, nil)
	writeEnrollFile(t, s.StateDir, `{"deployment_key":"`+key+`","server":"http://localhost:3000","allow_insecure_localhost":true}`, 0o600)
	if k, err := s.Resolve(); err != nil || !k.AllowInsecureLocalhost {
		t.Fatalf("k=%+v err=%v", k, err)
	}
	writeEnrollFile(t, s.StateDir, `{"deployment_key":"`+key+`","server":"http://evil.example.com","allow_insecure_localhost":true}`, 0o600)
	if _, err := s.Resolve(); err == nil {
		t.Fatal("plain http to a non-loopback host accepted")
	}
}

func TestEnvToken(t *testing.T) {
	s := sources(t, map[string]string{config.EnvEnrollToken: " " + token + "\n"})
	if k, err := s.Resolve(); err != nil || k.Token != token || k.Server != "" {
		t.Fatalf("k=%+v err=%v", k, err)
	}
	s = sources(t, map[string]string{config.EnvEnrollToken: "nope"})
	if _, err := s.Resolve(); err == nil {
		t.Fatal("malformed env token accepted")
	}
}

func TestPrecedence(t *testing.T) {
	s := sources(t, map[string]string{config.EnvEnrollToken: token})
	writeEnrollFile(t, s.StateDir, `{"deployment_key":"`+key+`"}`, 0o600)
	if k, _ := s.Resolve(); k.Token != key {
		t.Fatalf("file should beat env, got %+v", k)
	}
	regKey := "epd_" + strings.Repeat("R", 43)
	s.Registry = func() (Key, bool, error) { return checked(Key{Token: regKey, Source: "registry"}) }
	if k, _ := s.Resolve(); k.Token != regKey {
		t.Fatalf("registry should beat the file, got %+v", k)
	}
	s.Registry = func() (Key, bool, error) { return Key{}, false, errors.New("access denied") }
	if _, err := s.Resolve(); err == nil {
		t.Fatal("a failing higher-priority source must not fall through")
	}
}

func TestWriteFileRoundTrips(t *testing.T) {
	s := sources(t, nil)
	s.StateDir = filepath.Join(s.StateDir, "state") // created on write
	if err := WriteFile(s.StateDir, Key{Token: key, Server: "https://eu.example.com"}); err != nil {
		t.Fatal(err)
	}
	k, err := s.Resolve()
	if err != nil || k.Token != key || k.Server != "https://eu.example.com" {
		t.Fatalf("k=%+v err=%v", k, err)
	}
	if err := WriteFile(s.StateDir, Key{Token: "epd_short"}); err == nil {
		t.Fatal("malformed key written")
	}
	if err := RemoveFile(s.StateDir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resolve(); !errors.Is(err, ErrNone) {
		t.Fatalf("after RemoveFile: %v", err)
	}
	if err := RemoveFile(s.StateDir); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
}
