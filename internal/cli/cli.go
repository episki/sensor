// Package cli is the episki-sensor command line.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/enrollsrc"
	"github.com/episki/sensor/internal/hostfacts"
	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/protocol"
	"github.com/episki/sensor/internal/redact"
	"github.com/episki/sensor/internal/sensor"
	"github.com/episki/sensor/internal/service"
	"github.com/episki/sensor/internal/sqlguard"
	"github.com/episki/sensor/internal/version"
)

const usage = `episki-sensor: reports this device's inventory to episki, read-only.

Usage:
  episki-sensor enroll [--server https://<episki origin>] --token-file <file>
  episki-sensor run
  episki-sensor k8s --cluster-name <name>   (in-cluster Kubernetes collector)
  episki-sensor status [--json]
  episki-sensor queries [--json] [--fetch]
  episki-sensor version
  episki-sensor uninstall-credentials [--yes]
  episki-sensor set-deployment-key [--server <origin>] < key   (or --clear)
  episki-sensor activate [--server <origin>]   (approve this device in a browser)

Common flags:
  --config <path>   local config file (default: platform path; see README)

A sensor without credentials also enrolls itself when the service runs, with
a deployment key from (first found): macOS managed preferences
(com.episki.sensor: DeploymentKey, Server), the Windows registry
(HKLM\SOFTWARE\Policies\episki\Sensor, then HKLM\SOFTWARE\episki\Sensor),
<state dir>/enroll.json, or EPISKI_SENSOR_ENROLL_TOKEN.

Enroll flags:
  --server <origin>        episki origin, https only (env EPISKI_SENSOR_SERVER;
                           default https://app.episki.com)
  --token <epd_/epe_...>   deployment key or enrollment token (prefer
                           --token-file or env EPISKI_SENSOR_ENROLL_TOKEN:
                           argv is visible to ps)
  --token-file <path>      read the token from a file
  --insecure-localhost     allow http://localhost for development
  --force                  replace existing credentials

set-deployment-key (for installers and scripts; needs root/Administrator):
  reads a deployment key (epd_...) from stdin and saves it as
  <state dir>/enroll.json, readable by the sensor only. The running service
  enrolls with it within a minute.
  --server <origin>        episki origin for this key (default: the
                           configured one, else https://app.episki.com)
  --key <epd_...>          the key as an argument instead of stdin, for an
                           installer's custom action (the Windows MSI) that
                           has no stdin; prefer stdin elsewhere
  --from-file <path>       read {"deployment_key", "server"} from a key file
                           instead; refused unless only an administrator can
                           write it (and every folder above it) and no one
                           else can read it
  --insecure-localhost     allow http://localhost for development
  --clear                  remove the saved key instead

activate (needs root/Administrator): connect this device by approving it in
episki in a browser, as the person who will own it; no key needed. It prints
a URL and a code, then waits until the device is approved.
  --server <origin>        episki origin (default: configured, else
                           https://app.episki.com)
  --begin                  start, print the URL and code as JSON and exit;
                           the running service waits for the approval
  --if-needed              with --begin: do nothing when already enrolled or
                           a deployment key is configured
  --force                  even when already enrolled (replaces this sensor)
  --open-url               (Windows installer) open the approval page that a
                           --begin run as SYSTEM left, as the current user

k8s flags (one sensor per cluster, run in-cluster; see packaging/helm):
  --server <origin>            episki origin (env EPISKI_SENSOR_SERVER)
  --cluster-name <name>        the cluster's name in episki
                               (env EPISKI_SENSOR_CLUSTER_NAME)
  --cloud-resource-id <id>     EKS cluster ARN or AKS resource id, optional
                               (env EPISKI_SENSOR_CLUSTER_CLOUD_RESOURCE_ID)
  --token-file <path>          enrollment token, read whenever the sensor has
                               no credentials (env EPISKI_SENSOR_ENROLL_TOKEN_FILE,
                               or the token itself in EPISKI_SENSOR_ENROLL_TOKEN)
`

// Env is everything the CLI touches outside itself, injectable for tests.
type Env struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	// NewStore overrides the credential store (tests).
	NewStore func(stateDir string) creds.Store
	// RunService overrides service.Run (tests).
	RunService func(func(ctx context.Context) error) error
	Stdin      io.Reader
	// ManagedPrefs overrides the macOS managed preferences file self-enrollment
	// reads ("-" disables it; tests).
	ManagedPrefs string
}

func (e *Env) fill() {
	if e.Stdout == nil {
		e.Stdout = os.Stdout
	}
	if e.Stderr == nil {
		e.Stderr = os.Stderr
	}
	if e.Getenv == nil {
		e.Getenv = os.Getenv
	}
	if e.NewStore == nil {
		e.NewStore = func(dir string) creds.Store { return creds.NewFileStore(dir) }
	}
	if e.RunService == nil {
		e.RunService = service.Run
	}
	if e.Stdin == nil {
		e.Stdin = os.Stdin
	}
}

// Main runs the CLI and returns the process exit code.
func Main(args []string, env Env) int {
	env.fill()
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "enroll":
		err = cmdEnroll(rest, env)
	case "run":
		err = cmdRun(rest, env)
	case "k8s":
		err = cmdK8s(rest, env)
	case "status":
		err = cmdStatus(rest, env)
	case "queries":
		err = cmdQueries(rest, env)
	case "version", "--version", "-v":
		fmt.Fprintln(env.Stdout, version.String())
	case "uninstall-credentials":
		err = cmdUninstall(rest, env)
	case "set-deployment-key":
		err = cmdSetDeploymentKey(rest, env)
	case "activate":
		err = cmdActivate(rest, env)
	case "help", "--help", "-h":
		fmt.Fprint(env.Stdout, usage)
	default:
		fmt.Fprintf(env.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(env.Stderr, "episki-sensor %s: %s\n", cmd, redact.String(err.Error()))
			return 2
		}
		fmt.Fprintf(env.Stderr, "episki-sensor %s: %s\n", cmd, redact.String(err.Error()))
		return 1
	}
	return 0
}

type usageError struct{ error }

func usagef(format string, a ...any) error { return usageError{fmt.Errorf(format, a...)} }

func newFlagSet(name string, env Env) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usagef("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

// EnrollOptions are the parsed enroll flags.
type EnrollOptions struct {
	ConfigPath string
	Server     string
	Token      string
	Insecure   bool
	Force      bool
}

// ParseEnroll parses and validates enroll's flags (no I/O beyond --token-file).
func ParseEnroll(args []string, env Env) (*EnrollOptions, *config.Config, error) {
	env.fill()
	fs := newFlagSet("enroll", env)
	o := &EnrollOptions{}
	var tokenFile string
	fs.StringVar(&o.ConfigPath, "config", "", "config file")
	fs.StringVar(&o.Server, "server", "", "episki origin")
	fs.StringVar(&o.Token, "token", "", "enrollment token")
	fs.StringVar(&tokenFile, "token-file", "", "file holding the enrollment token")
	fs.BoolVar(&o.Insecure, "insecure-localhost", false, "allow http://localhost")
	fs.BoolVar(&o.Force, "force", false, "replace existing credentials")
	if err := parse(fs, args); err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load(o.ConfigPath, env.Getenv)
	if err != nil {
		return nil, nil, err
	}
	if o.Server == "" {
		o.Server = cfg.Server
	}
	if o.Server == "" {
		o.Server, o.Insecure = builtinServer(o.Insecure)
	}
	if _, err := protocol.ValidateServer(o.Server, o.Insecure); err != nil {
		return nil, nil, usageError{err}
	}
	if o.Token != "" && tokenFile != "" {
		return nil, nil, usagef("use --token or --token-file, not both")
	}
	if tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("reading token file: %w", err)
		}
		o.Token = strings.TrimSpace(string(b))
	}
	if o.Token == "" {
		o.Token = strings.TrimSpace(env.Getenv(config.EnvEnrollToken))
	}
	if o.Token == "" {
		return nil, nil, usagef("a deployment key or enrollment token is required (--token, --token-file or %s)", config.EnvEnrollToken)
	}
	if !protocol.IsEnrollmentToken(o.Token) {
		return nil, nil, usagef("the enrollment token has the wrong shape (expected epe_ or epd_ followed by 43 characters)")
	}
	return o, cfg, nil
}

func logger(cfg *config.Config, w io.Writer, defaultJSON bool) *slog.Logger {
	useJSON := defaultJSON
	switch cfg.LogFormat {
	case "json":
		useJSON = true
	case "text":
		useJSON = false
	}
	return redact.NewLogger(w, redact.ParseLevel(cfg.LogLevel), useJSON)
}

func runner(cfg *config.Config) (*osquery.Runner, string) {
	path := cfg.ResolveOsqueryi()
	if path == "" {
		return nil, ""
	}
	return &osquery.Runner{Path: path, Timeout: cfg.QueryTimeout(), WorkDir: cfg.StateDir + string(os.PathSeparator) + "osquery"}, path
}

func deps(env Env, cfg *config.Config, log *slog.Logger) sensor.Deps {
	r, path := runner(cfg)
	d := sensor.Deps{
		Store:       env.NewStore(cfg.StateDir),
		Config:      cfg,
		Log:         log,
		StateDir:    cfg.StateDir,
		OsqueryPath: path,
	}
	if r != nil {
		d.Runner = r
	}
	return d
}

func cmdEnroll(args []string, env Env) error {
	o, cfg, err := ParseEnroll(args, env)
	if err != nil {
		return err
	}
	log := logger(cfg, env.Stderr, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c, err := sensor.Enroll(ctx, sensor.EnrollOptions{
		Server: o.Server, Token: o.Token, AllowInsecureLocalhost: o.Insecure, Force: o.Force,
	}, deps(env, cfg, log))
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "Enrolled. sensor_id=%s server=%s credentials=%s\n", c.SensorID, c.Server, env.NewStore(cfg.StateDir).Location())
	fmt.Fprintln(env.Stdout, "Start the service (or run `episki-sensor run`) to begin checking in.")
	return nil
}

func loadCommon(name string, args []string, env Env, extra func(fs *flag.FlagSet)) (*config.Config, error) {
	fs := newFlagSet(name, env)
	var path string
	fs.StringVar(&path, "config", "", "config file")
	if extra != nil {
		extra(fs)
	}
	if err := parse(fs, args); err != nil {
		return nil, err
	}
	return config.Load(path, env.Getenv)
}

func cmdRun(args []string, env Env) error {
	cfg, err := loadCommon("run", args, env, nil)
	if err != nil {
		// Main prints err to stderr. A Windows service has no stderr, so the
		// refusal (an untrusted config file, say) also goes to the service log
		// in the default state directory: the service must not stop silently.
		if w, closeLog := service.LogWriter(env.Stderr, config.DefaultStateDir()); w != env.Stderr {
			redact.NewLogger(w, redact.ParseLevel("info"), true).Error("not starting: cannot load the local config", "err", err)
			closeLog()
		}
		return err
	}
	w, closeLog := service.LogWriter(env.Stderr, cfg.StateDir)
	defer closeLog()
	log := logger(cfg, w, true)
	d := deps(env, cfg, log)
	d.SelfEnroll = hostEnrollment(cfg, env)
	s := sensor.New(d)
	return env.RunService(s.Run)
}

// enrollSources is where a host sensor looks for a deployment key.
func enrollSources(cfg *config.Config, env Env) enrollsrc.Sources {
	return enrollsrc.Sources{StateDir: cfg.StateDir, Getenv: env.Getenv, ManagedPrefs: env.ManagedPrefs}
}

// hostEnrollment self-enrolls a host sensor with the first deployment key
// found (package enrollsrc), at the server that source names, else the
// configured one, else the built-in default.
func hostEnrollment(cfg *config.Config, env Env) *sensor.SelfEnrollment {
	src := enrollSources(cfg, env)
	return &sensor.SelfEnrollment{
		LoadPending:   func() (*enrollsrc.Pending, error) { return enrollsrc.LoadPending(cfg.StateDir) },
		RemovePending: func(deviceCode string) error { return enrollsrc.RemovePendingIf(cfg.StateDir, deviceCode) },
		Resolve: func() (sensor.EnrollTarget, error) {
			k, err := src.Resolve()
			if errors.Is(err, enrollsrc.ErrNone) {
				return sensor.EnrollTarget{}, sensor.ErrNoEnrollmentKey
			}
			if err != nil {
				return sensor.EnrollTarget{}, err
			}
			server, insecure := k.Server, k.AllowInsecureLocalhost
			if server == "" {
				server = cfg.Server
			}
			if server == "" {
				server, insecure = builtinServer(insecure)
			}
			return sensor.EnrollTarget{Server: server, AllowInsecureLocalhost: insecure, Token: k.Token, Source: k.Source}, nil
		},
	}
}

// StatusOptions are the parsed status flags.
type StatusOptions struct{ JSON bool }

func cmdStatus(args []string, env Env) error {
	var o StatusOptions
	cfg, err := loadCommon("status", args, env, func(fs *flag.FlagSet) { fs.BoolVar(&o.JSON, "json", false, "print JSON") })
	if err != nil {
		return err
	}
	store := env.NewStore(cfg.StateDir)
	c, cerr := store.Load()
	st, serr := sensor.LoadState(cfg.StateDir)
	_, osqPath := runner(cfg)

	out := map[string]any{
		"version":     version.Version,
		"credentials": store.Location(),
		"osqueryi":    osqPath,
	}
	switch {
	case cerr == nil:
		out["enrolled"] = true
		out["server"] = c.Server
		out["sensor_id"] = c.SensorID
		out["secret"] = redact.Hint(c.Secret)
		out["enrolled_at"] = c.EnrolledAt
		if !c.RotatedAt.IsZero() {
			out["rotated_at"] = c.RotatedAt
		}
		if c.PendingSecret != "" {
			out["rotation_pending_since"] = c.PendingSince
		}
	case errors.Is(cerr, creds.ErrNotEnrolled):
		out["enrolled"] = false
		out["deployment_key"] = enrollSources(cfg, env).Describe()
		if p, err := enrollsrc.LoadPending(cfg.StateDir); err != nil {
			// LoadPending rejects unknown fields, and the decoder names
			// the field: a malformed file can put a device code in err.
			out["browser_approval"] = "unusable: " + redact.String(err.Error())
		} else if p != nil {
			out["browser_approval"] = fmt.Sprintf("waiting for code %s at %s until %s", p.UserCode, p.VerificationURIComplete, p.ExpiresAt.Local().Format(time.RFC3339))
		}
	default:
		out["enrolled"] = false
		out["credentials_error"] = redact.String(cerr.Error())
	}
	if serr == nil {
		out["state"] = st
	}
	if o.JSON {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	tw := tabwriter.NewWriter(env.Stdout, 0, 2, 2, ' ', 0)
	keys := []string{"version", "enrolled", "deployment_key", "browser_approval", "server", "sensor_id", "secret", "enrolled_at", "rotated_at", "rotation_pending_since", "credentials", "credentials_error", "osqueryi"}
	for _, k := range keys {
		if v, ok := out[k]; ok && v != "" {
			fmt.Fprintf(tw, "%s:\t%v\n", k, v)
		}
	}
	if st != nil {
		fmt.Fprintf(tw, "osquery_version:\t%s\n", orDash(st.OsqueryVersion))
		if st.OsqueryError != "" {
			fmt.Fprintf(tw, "osquery_error:\t%s\n", st.OsqueryError)
		}
		fmt.Fprintf(tw, "policy_version:\t%s\n", orDash(st.PolicyVersion))
		fmt.Fprintf(tw, "last_checkin:\t%s\n", timeOrDash(st.LastCheckinAt))
		fmt.Fprintf(tw, "next_checkin:\t%s\n", timeOrDash(st.NextCheckinAt))
		if st.Cluster == nil {
			fmt.Fprintf(tw, "last_software_sent:\t%s (%d packages)\n", timeOrDash(st.LastSoftwareSentAt), st.LastSoftwareCount)
			fmt.Fprintf(tw, "last_containers_sent:\t%s (%d containers)\n", timeOrDash(st.LastContainersSentAt), st.LastContainerCount)
		} else {
			cs := st.Cluster
			fmt.Fprintf(tw, "cluster:\t%s (%s), %d nodes, %d workloads listed, summary sent: %v\n", cs.Name, orDash(cs.Version), cs.Nodes, cs.Workloads, cs.SummarySent)
			fmt.Fprintf(tw, "last_cluster_report:\t%s (%d nodes, %d workloads)\n", timeOrDash(cs.LastReportAt), cs.LastReportNodes, cs.LastReportWorkloads)
			if cs.ReportRefused != "" {
				fmt.Fprintf(tw, "cluster_report_refused:\t%s\n", cs.ReportRefused)
			}
			for _, p := range cs.Problems {
				fmt.Fprintf(tw, "cluster_problem:\t%s\n", p)
			}
		}
		fmt.Fprintf(tw, "last_results_sent:\t%s%s\n", timeOrDash(st.LastResultsAt), resultCounts(st.LastResultsCounts))
		if st.ResultsUnsupported {
			fmt.Fprintf(tw, "results:\tthe server does not accept posture results yet\n")
		}
		if st.CredentialsUnsaved {
			fmt.Fprintf(tw, "credentials_unsaved:\ttrue (running on credentials held in memory; check the state directory is writable)\n")
		}
		if st.CredentialsRejected {
			fmt.Fprintf(tw, "credentials_rejected:\ttrue (re-enroll with a new token)\n")
		}
		if st.LastError != "" {
			fmt.Fprintf(tw, "last_error:\t%s (%s)\n", st.LastError, timeOrDash(st.LastErrorAt))
		}
		for _, c := range st.Collections {
			line := fmt.Sprintf("%s: last run %s, %d collected (%d unchanged), %d skipped, host policy %s",
				orDash(c.Name), timeOrDash(c.LastRunAt), c.Collected, c.Unchanged, c.Skipped, orDash(c.HostPolicy))
			if c.Ignored != "" {
				line = fmt.Sprintf("%s: ignored (%s)", orDash(c.Name), c.Ignored)
			}
			if c.Error != "" {
				line += " — error: " + c.Error
			}
			fmt.Fprintf(tw, "collection:\t%s\n", line)
		}
	} else {
		fmt.Fprintf(tw, "state:\tno state yet (is the service running?)\n")
	}
	return tw.Flush()
}

// resultCounts renders " (pass 5, fail 1, …)" in a fixed status order.
func resultCounts(c map[string]int) string {
	if len(c) == 0 {
		return ""
	}
	var parts []string
	for _, k := range []string{"pass", "fail", "na", "error"} {
		if n := c[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, n))
		}
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func timeOrDash(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format(time.RFC3339)
}

// QueriesOptions are the parsed queries flags.
type QueriesOptions struct{ JSON, Fetch bool }

type queryLine struct {
	Source      string `json:"source"`
	Name        string `json:"name"`
	Platform    string `json:"platform"`
	Interval    int    `json:"interval_seconds,omitempty"`
	RunsHere    bool   `json:"runs_on_this_host"`
	RunAs       string `json:"run_as,omitempty"`
	Refused     string `json:"refused_by_local_guard,omitempty"`
	Query       string `json:"query"`
	Description string `json:"description,omitempty"`
}

func cmdQueries(args []string, env Env) error {
	var o QueriesOptions
	cfg, err := loadCommon("queries", args, env, func(fs *flag.FlagSet) {
		fs.BoolVar(&o.JSON, "json", false, "print JSON")
		fs.BoolVar(&o.Fetch, "fetch", false, "fetch the current pack from the server instead of the cached copy")
	})
	if err != nil {
		return err
	}
	var server *protocol.Config
	if o.Fetch {
		c, err := env.NewStore(cfg.StateDir).Load()
		if err != nil {
			return err
		}
		origin, err := protocol.ValidateServer(c.Server, c.AllowInsecureLocalhost)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if server, err = protocol.NewClient(origin).Config(ctx, c.Secret); err != nil {
			return err
		}
	} else if server, err = sensor.LoadCachedConfig(cfg.StateDir); err != nil {
		server = nil
	}

	var lines []queryLine
	add := func(src string, q protocol.ScheduledQuery) {
		l := queryLine{Source: src, Name: q.Name, Platform: q.Platform, Interval: q.Interval, RunAs: q.RunAs, Query: q.Query, Description: q.Description}
		l.RunsHere = hostfacts.PlatformMatches(q.Platform)
		if l.RunsHere {
			if err := sensor.CheckRunAs(q.RunAs, hostfacts.OsqueryPlatform()); err != nil {
				l.Refused, l.RunsHere = err.Error(), false
			}
		}
		if err := sqlguard.Check(q.Query); err != nil {
			l.Refused, l.RunsHere = err.Error(), false
		}
		lines = append(lines, l)
	}
	for _, q := range sensor.IdentityQueries {
		add("built-in (enrollment)", q)
	}
	if server != nil {
		for _, q := range server.Osquery.Schedule {
			add("server pack "+server.Osquery.Pack, q)
		}
	}
	if o.JSON {
		out := map[string]any{"queries": lines, "denied_tables": sqlguard.DeniedTables(), "denied_patterns": sqlguard.DeniedPatterns(), "denied_columns": sqlguard.DeniedColumns(), "pinned_queries": sqlguard.PinnedQueries()}
		if server != nil {
			out["policy_version"] = server.PolicyVersion
		}
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	if server == nil {
		fmt.Fprintln(env.Stdout, "No server pack cached yet (the service has not fetched one); use --fetch to ask the server. Built-in enrollment queries:")
	} else {
		fmt.Fprintf(env.Stdout, "Server pack %s (policy_version %s) and built-in enrollment queries:\n", server.Osquery.Pack, server.PolicyVersion)
	}
	for _, l := range lines {
		status := "runs here"
		if l.Refused != "" {
			status = "REFUSED: " + l.Refused
		} else if !l.RunsHere {
			status = "not this platform"
		}
		every := "once, at enrollment"
		if l.Interval > 0 {
			every = fmt.Sprintf("every %ds", l.Interval)
		}
		if l.RunAs == protocol.RunAsConsoleUser {
			every += ", as the logged-in user"
		}
		fmt.Fprintf(env.Stdout, "\n[%s] %s (%s, %s, %s)\n  %s\n", l.Source, l.Name, l.Platform, every, status, l.Query)
		if l.Description != "" {
			fmt.Fprintf(env.Stdout, "  %s\n", l.Description)
		}
	}
	fmt.Fprintln(env.Stdout, "\nTables this sensor refuses to query, whatever the server sends:")
	denied := sqlguard.DeniedTables()
	sort.Strings(denied)
	for _, d := range denied {
		fmt.Fprintf(env.Stdout, "  %s\n", d)
	}
	fmt.Fprintf(env.Stdout, "  and any table matching: %s\n", strings.Join(sqlguard.DeniedPatterns(), ", "))
	fmt.Fprintln(env.Stdout, "Columns it refuses to read:")
	for _, d := range sqlguard.DeniedColumns() {
		fmt.Fprintf(env.Stdout, "  %s\n", d)
	}
	fmt.Fprintln(env.Stdout, "The only queries that may name a denied table, and only as this exact text:")
	for _, d := range sqlguard.PinnedQueries() {
		fmt.Fprintf(env.Stdout, "  %s\n", d)
	}
	return nil
}

func cmdUninstall(args []string, env Env) error {
	var yes bool
	cfg, err := loadCommon("uninstall-credentials", args, env, func(fs *flag.FlagSet) { fs.BoolVar(&yes, "yes", false, "do not ask for confirmation") })
	if err != nil {
		return err
	}
	store := env.NewStore(cfg.StateDir)
	if !yes {
		fmt.Fprintf(env.Stdout, "Delete this sensor's credentials at %s? The sensor stops reporting; revoke it in episki too. [y/N] ", store.Location())
		var answer string
		_, _ = fmt.Fscanln(env.Stdin, &answer)
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return errors.New("aborted")
		}
	}
	// The saved key and any pending browser approval go first: with
	// credentials gone and either still there, a running service would
	// enroll itself again. If they cannot be removed, the credentials stay.
	// A key an MDM manages (a profile, Group Policy) stays too: remove it
	// there.
	if err := enrollsrc.RemoveFile(cfg.StateDir); err != nil {
		return fmt.Errorf("removing the saved deployment key (credentials left in place): %w", err)
	}
	if err := enrollsrc.RemovePending(cfg.StateDir); err != nil {
		return fmt.Errorf("removing the pending browser approval (credentials left in place): %w", err)
	}
	if err := store.Delete(); err != nil {
		return err
	}
	for _, f := range []string{"state.json", "server-config.json"} {
		_ = os.Remove(cfg.StateDir + string(os.PathSeparator) + f)
	}
	fmt.Fprintln(env.Stdout, "Credentials removed. Revoke the sensor in episki (Assets > Sensors) so its record is closed.")
	return nil
}

// maxKeyInput bounds what set-deployment-key reads from stdin.
const maxKeyInput = 4096

func cmdSetDeploymentKey(args []string, env Env) error {
	var server, keyArg, fromFile string
	var insecure, clear bool
	cfg, err := loadCommon("set-deployment-key", args, env, func(fs *flag.FlagSet) {
		fs.StringVar(&server, "server", "", "episki origin for this key")
		fs.StringVar(&keyArg, "key", "", "the key itself, for installers that cannot use stdin")
		fs.StringVar(&fromFile, "from-file", "", "read the key (and server) from a trusted key file")
		fs.BoolVar(&insecure, "insecure-localhost", false, "allow http://localhost")
		fs.BoolVar(&clear, "clear", false, "remove the saved key")
	})
	if err != nil {
		return err
	}
	if clear {
		if err := enrollsrc.RemoveFile(cfg.StateDir); err != nil {
			return err
		}
		fmt.Fprintln(env.Stdout, "Deployment key removed.")
		return nil
	}
	if fromFile != "" {
		if server != "" || insecure || keyArg != "" {
			return usagef("--from-file takes the key and server from the file")
		}
		k, err := enrollsrc.ReadKeyFile(fromFile)
		if err != nil {
			return err
		}
		if err := enrollsrc.WriteFile(cfg.StateDir, k); err != nil {
			return err
		}
		fmt.Fprintf(env.Stdout, "Deployment key from %s saved to %s.\n", fromFile, filepath.Join(cfg.StateDir, enrollsrc.FileName))
		return nil
	}
	key := strings.TrimSpace(keyArg)
	if key == "" {
		b, err := io.ReadAll(io.LimitReader(env.Stdin, maxKeyInput+1))
		if err != nil {
			return fmt.Errorf("reading the key from stdin: %w", err)
		}
		if len(b) > maxKeyInput {
			return usagef("stdin is too large to hold a deployment key")
		}
		key = strings.TrimSpace(string(b))
	}
	if key == "" {
		return usagef("pipe the deployment key on stdin, e.g. echo \"$KEY\" | episki-sensor set-deployment-key")
	}
	if !protocol.IsEnrollmentToken(key) {
		return usagef("the deployment key has the wrong shape (expected epd_ or epe_ followed by 43 characters)")
	}
	if server != "" {
		if _, err := protocol.ValidateServer(server, insecure); err != nil {
			return usageError{err}
		}
	}
	if err := enrollsrc.WriteFile(cfg.StateDir, enrollsrc.Key{Token: key, Server: server, AllowInsecureLocalhost: insecure}); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "Deployment key saved to %s. The sensor service enrolls with it within a minute; check with `episki-sensor status`.\n",
		filepath.Join(cfg.StateDir, enrollsrc.FileName))
	return nil
}

// builtinServer is the server a build names when nothing else does
// (version.DefaultServer), and whether to allow plain http to it. Release
// builds name https://app.episki.com. A development build linked with a
// loopback http default (-X …version.DefaultServer=http://localhost:3000)
// may use it without --insecure-localhost: whoever built the binary chose
// it, and ValidateServer still allows http only to a loopback host.
func builtinServer(insecure bool) (string, bool) {
	s := version.DefaultServer
	if _, err := protocol.ValidateServer(s, false); err != nil {
		if _, err := protocol.ValidateServer(s, true); err == nil {
			return s, true
		}
	}
	return s, insecure
}
