package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/config"
)

func TestParseK8s(t *testing.T) {
	te := newEnv(t)
	te.vars[config.EnvServer] = "https://app.example.com"
	te.vars[EnvClusterName] = "prod"
	te.vars[EnvClusterCloudID] = "arn:aws:eks:us-east-1:123456789012:cluster/prod"
	o, _, err := ParseK8s(nil, te.Env)
	if err != nil || o.Server != "https://app.example.com" || o.ClusterName != "prod" || o.CloudResourceID == "" {
		t.Fatalf("o=%+v err=%v", o, err)
	}

	for name, mutate := range map[string]func(){
		"no cluster name":     func() { te.vars[EnvClusterName] = "" },
		"bad cloud id":        func() { te.vars[EnvClusterCloudID] = "i-0abc" },
		"no server":           func() { te.vars[config.EnvServer] = "" },
		"plain http server":   func() { te.vars[config.EnvServer] = "http://app.example.com" },
		"overlong name":       func() { te.vars[EnvClusterName] = strings.Repeat("x", 256) },
		"unexpected argument": func() {},
	} {
		t.Run(name, func(t *testing.T) {
			saved := map[string]string{}
			for k, v := range te.vars {
				saved[k] = v
			}
			defer func() { te.vars = saved }()
			mutate()
			args := []string{}
			if name == "unexpected argument" {
				args = []string{"extra"}
			}
			if _, _, err := ParseK8s(args, te.Env); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestEnrollTokenFromFileIsReadEachTime(t *testing.T) {
	te := newEnv(t)
	path := filepath.Join(t.TempDir(), "token")
	o := &K8sOptions{TokenFile: path}
	read := enrollToken(o, te.Env)
	if _, err := read(); err == nil {
		t.Fatal("a missing token file was accepted")
	}
	if err := os.WriteFile(path, []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := read(); err != nil || tok != goodToken {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	if err := os.WriteFile(path, []byte("not-a-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := read(); err == nil {
		t.Fatal("a malformed token was accepted")
	}

	// Without a file, the token itself from the environment.
	o.TokenFile = ""
	if _, err := read(); err == nil {
		t.Fatal("no token configured, yet one was returned")
	}
	te.vars[config.EnvEnrollToken] = goodToken
	if tok, err := read(); err != nil || tok != goodToken {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
}

func TestK8sOutsideAPodExitsWithAReason(t *testing.T) {
	te := newEnv(t)
	te.vars[config.EnvServer] = "https://app.example.com"
	te.vars[EnvClusterName] = "prod"
	if code := Main([]string{"k8s"}, te.Env); code != 1 || !strings.Contains(te.err.String(), "KUBERNETES_SERVICE_HOST") {
		t.Fatalf("code=%d stderr=%s", code, te.err.String())
	}
}
