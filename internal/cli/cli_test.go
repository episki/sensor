package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/fakecore"
)

type testEnv struct {
	Env
	out, err *bytes.Buffer
	store    *creds.MemoryStore
	vars     map[string]string
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	secureTestFile(t, cfgPath)
	te := &testEnv{out: &bytes.Buffer{}, err: &bytes.Buffer{}, store: creds.NewMemoryStore()}
	te.vars = map[string]string{
		config.EnvConfigFile: cfgPath,
		config.EnvStateDir:   filepath.Join(dir, "state"),
		config.EnvOsqueryi:   filepath.Join(dir, "no-osqueryi"),
	}
	te.Env = Env{
		Stdout:   te.out,
		Stderr:   te.err,
		Getenv:   func(k string) string { return te.vars[k] },
		NewStore: func(string) creds.Store { return te.store },
		Stdin:    strings.NewReader(""),
	}
	return te
}

var goodToken = "epe_" + strings.Repeat("A", 43)

func TestParseEnroll(t *testing.T) {
	te := newEnv(t)
	o, _, err := ParseEnroll([]string{"--server", "https://app.example.com", "--token", goodToken}, te.Env)
	if err != nil || o.Server != "https://app.example.com" || o.Token != goodToken {
		t.Fatalf("o=%+v err=%v", o, err)
	}

	// Token from env, server from env (via config).
	te.vars[config.EnvEnrollToken] = goodToken
	te.vars[config.EnvServer] = "https://env.example.com"
	o, _, err = ParseEnroll(nil, te.Env)
	if err != nil || o.Server != "https://env.example.com" || o.Token != goodToken {
		t.Fatalf("env: o=%+v err=%v", o, err)
	}
	delete(te.vars, config.EnvEnrollToken)
	delete(te.vars, config.EnvServer)

	// Token from file.
	tf := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tf, []byte(goodToken+"\n"), 0o600)
	if o, _, err = ParseEnroll([]string{"--server", "https://a.example.com", "--token-file", tf}, te.Env); err != nil || o.Token != goodToken {
		t.Fatalf("token file: %v", err)
	}

	bad := [][]string{
		{"--token", goodToken},                                     // no server
		{"--server", "https://a.example.com"},                      // no token
		{"--server", "http://a.example.com", "--token", goodToken}, // http
		{"--server", "http://a.example.com", "--token", goodToken, "--insecure-localhost"},
		{"--server", "https://a.example.com", "--token", "epe_short"},
		{"--server", "https://a.example.com", "--token", "eps_" + strings.Repeat("A", 43)},
		{"--server", "https://a.example.com", "--token", goodToken, "--token-file", tf},
		{"--server", "https://a.example.com", "--token", goodToken, "extra"},
		{"--bogus"},
	}
	for _, args := range bad {
		if _, _, err := ParseEnroll(args, te.Env); err == nil {
			t.Errorf("ParseEnroll(%v) accepted", args)
		}
	}
	if _, _, err := ParseEnroll([]string{"--server", "http://localhost:3000", "--token", goodToken, "--insecure-localhost"}, te.Env); err != nil {
		t.Errorf("insecure localhost refused: %v", err)
	}
}

func TestMainExitCodes(t *testing.T) {
	te := newEnv(t)
	if code := Main(nil, te.Env); code != 2 {
		t.Errorf("no args = %d", code)
	}
	if code := Main([]string{"frobnicate"}, te.Env); code != 2 {
		t.Errorf("unknown = %d", code)
	}
	if code := Main([]string{"version"}, te.Env); code != 0 || !strings.Contains(te.out.String(), "episki-sensor") {
		t.Errorf("version = %d %q", code, te.out.String())
	}
	if code := Main([]string{"enroll", "--server", "https://a.example.com", "--token", "epe_bad"}, te.Env); code != 2 {
		t.Errorf("bad enroll = %d", code)
	}
}

func TestEnrollStatusQueriesUninstall(t *testing.T) {
	token := fakecore.NewToken()
	core := fakecore.New(token)
	defer core.Close()
	te := newEnv(t)

	code := Main([]string{"enroll", "--server", core.URL(), "--token", token, "--insecure-localhost"}, te.Env)
	if code != 0 {
		t.Fatalf("enroll = %d: %s", code, te.err.String())
	}
	if strings.Contains(te.out.String()+te.err.String(), token[4:]) {
		t.Fatal("token printed")
	}
	c, err := te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	te.out.Reset()
	if code := Main([]string{"status"}, te.Env); code != 0 {
		t.Fatalf("status = %d: %s", code, te.err.String())
	}
	if !strings.Contains(te.out.String(), c.SensorID) || strings.Contains(te.out.String(), c.Secret) {
		t.Fatalf("status output wrong or leaks secret: %s", te.out.String())
	}

	te.out.Reset()
	if code := Main([]string{"queries", "--fetch"}, te.Env); code != 0 {
		t.Fatalf("queries = %d: %s", code, te.err.String())
	}
	out := te.out.String()
	for _, want := range []string{"SELECT * FROM system_info;", "episki-baseline", "curl", "shell_history"} {
		if !strings.Contains(out, want) {
			t.Errorf("queries output missing %q", want)
		}
	}

	te.out.Reset()
	if code := Main([]string{"queries", "--json"}, te.Env); code != 0 || !strings.Contains(te.out.String(), `"denied_tables"`) {
		t.Fatalf("queries --json = %d", code)
	}

	if code := Main([]string{"uninstall-credentials"}, te.Env); code != 1 {
		t.Fatalf("uninstall without confirmation should abort, got %d", code)
	}
	if code := Main([]string{"uninstall-credentials", "--yes"}, te.Env); code != 0 {
		t.Fatalf("uninstall = %d", code)
	}
	if _, err := te.store.Load(); err == nil {
		t.Fatal("credentials still present")
	}
}

func TestRunUsesServiceRunner(t *testing.T) {
	te := newEnv(t)
	called := false
	te.RunService = func(fn func(ctx context.Context) error) error {
		called = true
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return fn(ctx)
	}
	if code := Main([]string{"run"}, te.Env); code != 0 || !called {
		t.Fatalf("run = %d called=%v: %s", code, called, te.err.String())
	}
}
