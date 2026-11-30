package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/enrollsrc"
	"github.com/episki/sensor/internal/fakecore"
	"github.com/episki/sensor/internal/sensor"
	"github.com/episki/sensor/internal/version"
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
		Stdout:       te.out,
		Stderr:       te.err,
		Getenv:       func(k string) string { return te.vars[k] },
		NewStore:     func(string) creds.Store { return te.store },
		Stdin:        strings.NewReader(""),
		ManagedPrefs: "-",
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

	// No server anywhere: the built-in default. A deployment key works too.
	key := "epd_" + strings.Repeat("B", 43)
	if o, _, err = ParseEnroll([]string{"--token", key}, te.Env); err != nil || o.Server != version.DefaultServer || o.Token != key {
		t.Fatalf("default server / deployment key: o=%+v err=%v", o, err)
	}

	bad := [][]string{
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

// set-deployment-key saves a key the service's self-enrollment then uses,
// status reports where it came from (never the key), and --clear and
// uninstall-credentials remove it.
func TestSetDeploymentKeyFeedsSelfEnrollment(t *testing.T) {
	te := newEnv(t)
	key := "epd_" + strings.Repeat("K", 43)
	cfg, err := config.Load("", te.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	resolve := hostEnrollment(cfg, te.Env).Resolve
	if _, err := resolve(); !errors.Is(err, sensor.ErrNoEnrollmentKey) {
		t.Fatalf("no key: %v", err)
	}

	te.Stdin = strings.NewReader(key + "\n")
	if code := Main([]string{"set-deployment-key"}, te.Env); code != 0 {
		t.Fatalf("set-deployment-key = %d: %s", code, te.err.String())
	}
	target, err := resolve()
	if err != nil || target.Token != key || target.Server != version.DefaultServer {
		t.Fatalf("target=%+v err=%v", target, err)
	}

	te.vars[config.EnvServer] = "https://configured.example.com"
	cfg, _ = config.Load("", te.Getenv)
	if target, _ := hostEnrollment(cfg, te.Env).Resolve(); target.Server != "https://configured.example.com" {
		t.Fatalf("configured server not used: %+v", target)
	}
	te.Stdin = strings.NewReader(key)
	if code := Main([]string{"set-deployment-key", "--server", "https://eu.example.com"}, te.Env); code != 0 {
		t.Fatalf("with --server = %d: %s", code, te.err.String())
	}
	if target, _ := hostEnrollment(cfg, te.Env).Resolve(); target.Server != "https://eu.example.com" {
		t.Fatalf("the key's own server should win: %+v", target)
	}

	te.out.Reset()
	if code := Main([]string{"status"}, te.Env); code != 0 {
		t.Fatalf("status = %d", code)
	}
	if out := te.out.String(); !strings.Contains(out, "enroll.json") || strings.Contains(out, key) {
		t.Fatalf("status: %s", out)
	}

	for _, bad := range []string{"", "epd_short", "eps_" + strings.Repeat("A", 43)} {
		te.Stdin = strings.NewReader(bad)
		if code := Main([]string{"set-deployment-key"}, te.Env); code != 2 {
			t.Errorf("key %q accepted (%d)", bad, code)
		}
	}
	if strings.Contains(te.err.String(), key) {
		t.Fatal("an error leaked the key")
	}

	if code := Main([]string{"set-deployment-key", "--clear"}, te.Env); code != 0 {
		t.Fatalf("--clear = %d", code)
	}
	if _, err := resolve(); !errors.Is(err, sensor.ErrNoEnrollmentKey) {
		t.Fatalf("after --clear: %v", err)
	}
	te.Stdin = strings.NewReader(key)
	Main([]string{"set-deployment-key"}, te.Env)
	if code := Main([]string{"uninstall-credentials", "--yes"}, te.Env); code != 0 {
		t.Fatalf("uninstall = %d: %s", code, te.err.String())
	}
	if _, err := resolve(); !errors.Is(err, sensor.ErrNoEnrollmentKey) {
		t.Fatal("uninstall-credentials left the key, so the service would re-enroll")
	}
}

func TestActivateBeginLeavesItToTheService(t *testing.T) {
	core := fakecore.New(fakecore.NewToken())
	defer core.Close()
	te := newEnv(t)
	if code := Main([]string{"activate", "--begin", "--if-needed", "--server", core.URL(), "--insecure-localhost"}, te.Env); code != 0 {
		t.Fatalf("activate --begin = %d: %s", code, te.err.String())
	}
	var out map[string]any
	if err := json.Unmarshal(te.out.Bytes(), &out); err != nil || out["needed"] != true || out["user_code"] == "" {
		t.Fatalf("output %q: %v", te.out.String(), err)
	}
	if strings.Contains(te.out.String(), "epc_") {
		t.Fatal("the device code was printed")
	}
	cfg, _ := config.Load("", te.Getenv)
	p, err := enrollsrc.LoadPending(cfg.StateDir)
	if err != nil || p == nil || p.UserCode != out["user_code"] {
		t.Fatalf("pending = %+v, %v", p, err)
	}

	te.out.Reset()
	if code := Main([]string{"status"}, te.Env); code != 0 || !strings.Contains(te.out.String(), "waiting for code "+p.UserCode) {
		t.Fatalf("status = %d: %s", code, te.out.String())
	}

	// The service's self-enrollment polls it: approve, then one cycle.
	core.SetDevice(p.UserCode, "approved")
	d := deps(te.Env, cfg, nil)
	d.SelfEnroll = hostEnrollment(cfg, te.Env)
	sensor.New(d).Cycle(context.Background())
	if _, err := te.store.Load(); err != nil {
		t.Fatalf("the service did not enroll from the approval: %v", err)
	}
	if p, _ := enrollsrc.LoadPending(cfg.StateDir); p != nil {
		t.Fatal("the finished approval was left behind")
	}

	// Enrolled now: --if-needed does nothing.
	te.out.Reset()
	if code := Main([]string{"activate", "--begin", "--if-needed", "--server", core.URL(), "--insecure-localhost"}, te.Env); code != 0 || !strings.Contains(te.out.String(), `"needed": false`) {
		t.Fatalf("enrolled: %d %s", code, te.out.String())
	}
	if len(core.DeviceStarts) != 1 {
		t.Fatal("started an approval for an enrolled sensor")
	}
}

func TestActivateIfNeededDefersToADeploymentKey(t *testing.T) {
	te := newEnv(t)
	te.vars[config.EnvEnrollToken] = "epd_" + strings.Repeat("K", 43)
	if code := Main([]string{"activate", "--begin", "--if-needed"}, te.Env); code != 0 || !strings.Contains(te.out.String(), "deployment key") {
		t.Fatalf("%d: %s %s", code, te.out.String(), te.err.String())
	}
}

func TestActivateInteractiveWaitsForApproval(t *testing.T) {
	core := fakecore.New(fakecore.NewToken())
	defer core.Close()
	core.SetDeviceInterval(1)
	te := newEnv(t)
	go func() {
		for i := 0; i < 50; i++ {
			time.Sleep(50 * time.Millisecond)
			if codes := core.UserCodes(); len(codes) == 1 {
				core.SetDevice(codes[0], "approved")
				return
			}
		}
	}()
	if code := Main([]string{"activate", "--server", core.URL(), "--insecure-localhost"}, te.Env); code != 0 {
		t.Fatalf("activate = %d: %s", code, te.err.String())
	}
	if !strings.Contains(te.out.String(), "/sensors/activate?code=") || !strings.Contains(te.out.String(), "Approved") {
		t.Fatalf("output: %s", te.out.String())
	}
	if _, err := te.store.Load(); err != nil {
		t.Fatal(err)
	}
}

func TestActivateDenied(t *testing.T) {
	core := fakecore.New(fakecore.NewToken())
	defer core.Close()
	core.SetDeviceInterval(1)
	te := newEnv(t)
	go func() {
		for i := 0; i < 50; i++ {
			time.Sleep(50 * time.Millisecond)
			if codes := core.UserCodes(); len(codes) == 1 {
				core.SetDevice(codes[0], "denied")
				return
			}
		}
	}()
	if code := Main([]string{"activate", "--server", core.URL(), "--insecure-localhost"}, te.Env); code != 1 || !strings.Contains(te.err.String(), "denied") {
		t.Fatalf("activate = %d: %s", code, te.err.String())
	}
}

// A development build linked with a loopback http default may use it without
// --insecure-localhost; any other http default stays refused.
func TestBuiltinServerAllowsOnlyALoopbackHTTPDefault(t *testing.T) {
	saved := version.DefaultServer
	t.Cleanup(func() { version.DefaultServer = saved })
	for server, want := range map[string]bool{
		"https://app.episki.com":  false,
		"http://localhost:3010":   true,
		"http://127.0.0.1:3010":   true,
		"http://evil.example.com": false,
	} {
		version.DefaultServer = server
		if s, insecure := builtinServer(false); s != server || insecure != want {
			t.Errorf("%s: insecure = %v, want %v", server, insecure, want)
		}
	}
	version.DefaultServer = "http://localhost:3010"
	te := newEnv(t)
	if o, _, err := ParseEnroll([]string{"--token", goodToken}, te.Env); err != nil || o.Server != "http://localhost:3010" || !o.Insecure {
		t.Fatalf("o=%+v err=%v", o, err)
	}
	// Naming an http server explicitly still needs the flag.
	if _, _, err := ParseEnroll([]string{"--server", "http://localhost:3010", "--token", goodToken}, te.Env); err == nil {
		t.Fatal("an explicit http server was accepted without --insecure-localhost")
	}
}

// --key is for an installer's custom action, which has no stdin.
func TestSetDeploymentKeyFromArgument(t *testing.T) {
	te := newEnv(t)
	key := "epd_" + strings.Repeat("A", 43)
	if code := Main([]string{"set-deployment-key", "--key", key, "--server", "https://eu.example.com"}, te.Env); code != 0 {
		t.Fatalf("set-deployment-key --key = %d: %s", code, te.err.String())
	}
	cfg, _ := config.Load("", te.Getenv)
	target, err := hostEnrollment(cfg, te.Env).Resolve()
	if err != nil || target.Token != key || target.Server != "https://eu.example.com" {
		t.Fatalf("target=%+v err=%v", target, err)
	}
	if code := Main([]string{"set-deployment-key", "--key", "epd_short"}, te.Env); code != 2 {
		t.Fatalf("malformed --key accepted (%d)", code)
	}
}

// An enrollment file whose error quotes the key (here as an unknown field
// name) never puts the key in status output.
func TestStatusRedactsAnUnusableKeySource(t *testing.T) {
	te := newEnv(t)
	cfg, _ := config.Load("", te.Getenv)
	key := "epd_" + strings.Repeat("Z", 43)
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(cfg.StateDir, enrollsrc.FileName)
	if err := os.WriteFile(p, []byte(`{"`+key+`":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	secureTestFile(t, p)
	te.out.Reset()
	if code := Main([]string{"status"}, te.Env); code != 0 {
		t.Fatalf("status = %d: %s", code, te.err.String())
	}
	out := te.out.String()
	if !strings.Contains(out, "unusable") || strings.Contains(out, key[4:]) {
		t.Fatalf("status: %s", out)
	}
}

// A malformed pending approval whose unknown field is a device code: the
// decoder names the field, and status must not print it.
func TestStatusRedactsAnUnusablePendingApproval(t *testing.T) {
	te := newEnv(t)
	cfg, _ := config.Load("", te.Getenv)
	code := "epc_" + strings.Repeat("Q", 43)
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(cfg.StateDir, enrollsrc.PendingFileName)
	if err := os.WriteFile(p, []byte(`{"`+code+`":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	secureTestFile(t, p)
	for _, args := range [][]string{{"status"}, {"status", "--json"}} {
		te.out.Reset()
		if rc := Main(args, te.Env); rc != 0 {
			t.Fatalf("%v = %d: %s", args, rc, te.err.String())
		}
		out := te.out.String()
		if !strings.Contains(out, "unusable") || strings.Contains(out, code[4:]) {
			t.Fatalf("%v: %s", args, out)
		}
	}
}

// --from-file (the macOS installer's episki-sensor.json) is refused unless
// the file is private to the sensor's user.
func TestSetDeploymentKeyFromFile(t *testing.T) {
	te := newEnv(t)
	key := "epd_" + strings.Repeat("F", 43)
	dir := t.TempDir()
	p := filepath.Join(dir, "episki-sensor.json")
	if err := os.WriteFile(p, []byte(`{"deployment_key":"`+key+`","server":"https://eu.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	secureTestFile(t, p)
	if code := Main([]string{"set-deployment-key", "--from-file", p}, te.Env); code != 0 {
		t.Fatalf("--from-file = %d: %s", code, te.err.String())
	}
	cfg, _ := config.Load("", te.Getenv)
	if target, err := hostEnrollment(cfg, te.Env).Resolve(); err != nil || target.Token != key || target.Server != "https://eu.example.com" {
		t.Fatalf("target=%+v err=%v", target, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		if code := Main([]string{"set-deployment-key", "--from-file", p}, te.Env); code == 0 {
			t.Fatal("a key file others can read was accepted")
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if code := Main([]string{"set-deployment-key", "--from-file", p}, te.Env); code == 0 {
			t.Fatal("a key file in a folder anyone can write was accepted")
		}
		_ = os.Chmod(dir, 0o700)
	}
	if strings.Contains(te.err.String(), key[4:]) {
		t.Fatal("an error leaked the key")
	}
}

func TestActivateBeginRefusesForce(t *testing.T) {
	te := newEnv(t)
	if code := Main([]string{"activate", "--begin", "--force"}, te.Env); code != 2 || !strings.Contains(te.err.String(), "interactively") {
		t.Fatalf("activate --begin --force = %d: %s", code, te.err.String())
	}
}

// --open-url, run as the installing user, does not need the service's config.
func TestActivateOpenURLWithoutReadableConfig(t *testing.T) {
	te := newEnv(t)
	te.vars[config.EnvConfigFile] = filepath.Join(t.TempDir(), "absent", "config.json") // unreadable for this user
	_, cfg, err := parseActivate([]string{"--open-url"}, te.Env)
	if err != nil || cfg.StateDir != te.vars[config.EnvStateDir] {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	if _, _, err := parseActivate([]string{"--begin"}, te.Env); err == nil {
		t.Fatal("--begin ignored an unreadable config")
	}
}
