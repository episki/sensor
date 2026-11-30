// Package osquery runs osquery's interactive shell one query at a time:
// `<osquery> -S --json --disable_extensions=true "<sql>"`, with a timeout, an
// output cap, a minimal environment and a fixed argv. It is the only program
// the sensor service ever runs. On macOS a query the server marks
// `run_as: console_user` runs it behind two fixed system wrappers,
// /bin/launchctl and /usr/bin/sudo, to run as the logged-in user
// (console.go, console_darwin.go); nothing else is ever executed.
//
// -S selects shell mode explicitly. The packages bundle osquery's own binary,
// which on macOS and Linux is named osqueryd and would otherwise start as a
// daemon (osquery picks the mode from its file name); osqueryi accepts -S too,
// so every install runs the same argv.
//
// Why one-shot osqueryi rather than a long-running osqueryd with an
// extension socket: no daemon to supervise, no socket to secure, nothing
// cached between runs, and every query is visibly the exact SQL the server
// sent (after the local guard in package sqlguard). The pack is ~15 queries an
// hour, so the per-process start cost does not matter.
//
// Extensions are disabled so a query can only reach osquery's built-in tables,
// which the local denylist is written against.
package osquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/episki/sensor/internal/sqlguard"
)

// Row is one result row; osquery reports every column as text.
type Row map[string]string

// ErrUnavailable means there is no usable osqueryi; the sensor falls back to
// native host facts and reports osquery_version null.
var ErrUnavailable = errors.New("osqueryi is not available")

// shellFlag forces osquery's shell mode whatever the binary is called.
const shellFlag = "-S"

// DefaultMaxOutput caps one query's stdout (a large package list is a few MB).
const DefaultMaxOutput = 32 * 1024 * 1024

// Runner runs queries through one osqueryi binary.
type Runner struct {
	Path      string
	Timeout   time.Duration
	MaxOutput int
	// WorkDir is osqueryi's working directory and $HOME, so its shell history
	// and scratch database land in the sensor's state dir, not root's home.
	WorkDir string
}

// Available reports whether Path points at an acceptable binary.
func (r *Runner) Available() error {
	_, err := r.binary()
	return err
}

// binary checks Path and returns the resolved file to execute. Executing the
// resolved path, not Path, means a link changed after the check cannot
// redirect the exec.
func (r *Runner) binary() (string, error) {
	if r == nil || r.Path == "" {
		return "", ErrUnavailable
	}
	return checkBinary(r.Path)
}

// Run executes one guarded query and returns its rows.
func (r *Runner) Run(ctx context.Context, sql string) ([]Row, error) {
	if err := sqlguard.Check(sql); err != nil {
		return nil, fmt.Errorf("refused by local guard: %w", err)
	}
	out, err := r.exec(ctx, shellFlag, "--json", "--disable_extensions=true", sql)
	if err != nil {
		return nil, err
	}
	return parseRows(out)
}

var versionRE = regexp.MustCompile(`(\d+\.\d+\.\d+[0-9A-Za-z.\-+]*)`)

// Version returns osqueryi's version (`osqueryi --version`).
func (r *Runner) Version(ctx context.Context) (string, error) {
	out, err := r.exec(ctx, shellFlag, "--version")
	if err != nil {
		return "", err
	}
	m := versionRE.FindString(string(out))
	if m == "" {
		return "", fmt.Errorf("could not read a version from osqueryi --version")
	}
	if len(m) > 64 {
		m = m[:64]
	}
	return m, nil
}

func (r *Runner) exec(ctx context.Context, args ...string) ([]byte, error) {
	bin, err := r.binary()
	if err != nil {
		return nil, err
	}
	return r.start(ctx, launch{bin: bin, args: args, home: r.WorkDir, ownWorkDir: true})
}

// launch is one osqueryi process: the binary and its arguments, optionally
// behind a fixed wrapper argv (console_user queries, console_darwin.go).
type launch struct {
	wrapper []string
	bin     string
	args    []string
	// home is $HOME and, when set, the working directory.
	home string
	// ownWorkDir creates home (0700) first: the sensor's own state dir.
	ownWorkDir bool
	// configure adjusts the command before it starts (process group, cancel).
	configure func(*exec.Cmd)
}

func (r *Runner) start(ctx context.Context, l launch) ([]byte, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	argv := append(append(append([]string{}, l.wrapper...), l.bin), l.args...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = minimalEnv(l.home)
	if l.home != "" {
		if !l.ownWorkDir {
			cmd.Dir = l.home
		} else if err := os.MkdirAll(l.home, 0o700); err == nil {
			cmd.Dir = l.home
		}
	}
	if l.configure != nil {
		l.configure(cmd)
	}
	cmd.Stdin = nil
	max := r.MaxOutput
	if max <= 0 {
		max = DefaultMaxOutput
	}
	stdout := &capped{max: max}
	stderr := &capped{max: 64 * 1024}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 5 * time.Second

	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("osqueryi timed out after %s", timeout)
	}
	if stdout.overflow {
		return nil, fmt.Errorf("osqueryi output exceeded %d bytes", max)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("osqueryi failed: %v: %s", err, msg)
	}
	return stdout.buf.Bytes(), nil
}

func minimalEnv(home string) []string {
	env := []string{"LANG=C", "LC_ALL=C"}
	if home != "" {
		env = append(env, "HOME="+home)
	}
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SystemRoot", "windir", "SystemDrive", "ProgramData", "ProgramFiles"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
	} else {
		env = append(env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
	}
	return env
}

// capped is an io.Writer that stops buffering after max bytes.
type capped struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.overflow = true
		room := c.max - c.buf.Len()
		if room > 0 {
			c.buf.Write(p[:room])
		}
		return len(p), nil // keep draining so the child never blocks
	}
	return c.buf.Write(p)
}

var _ io.Writer = (*capped)(nil)

func parseRows(out []byte) ([]Row, error) {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return []Row{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var raw []map[string]any
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("osqueryi returned invalid JSON: %w", err)
	}
	rows := make([]Row, 0, len(raw))
	for _, m := range raw {
		row := make(Row, len(m))
		for k, v := range m {
			switch x := v.(type) {
			case nil:
				row[k] = ""
			case string:
				row[k] = x
			default:
				row[k] = fmt.Sprint(x)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
