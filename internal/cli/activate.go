package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/enrollsrc"
	"github.com/episki/sensor/internal/sensor"
)

// ActivateOptions are the parsed activate flags.
type ActivateOptions struct {
	ConfigPath string
	Server     string
	Insecure   bool
	Force      bool
	// Begin starts the approval and leaves the polling to the service.
	Begin bool
	// IfNeeded (with Begin) does nothing when the sensor is enrolled or has
	// a deployment key.
	IfNeeded bool
	// OpenURL opens the URL a SYSTEM `--begin` left (Windows installer).
	OpenURL bool
}

func parseActivate(args []string, env Env) (*ActivateOptions, *config.Config, error) {
	fs := newFlagSet("activate", env)
	o := &ActivateOptions{}
	fs.StringVar(&o.ConfigPath, "config", "", "config file")
	fs.StringVar(&o.Server, "server", "", "episki origin")
	fs.BoolVar(&o.Insecure, "insecure-localhost", false, "allow http://localhost")
	fs.BoolVar(&o.Force, "force", false, "even when already enrolled")
	fs.BoolVar(&o.Begin, "begin", false, "start, and let the service wait for the approval")
	fs.BoolVar(&o.IfNeeded, "if-needed", false, "with --begin: only when not enrolled and no deployment key")
	fs.BoolVar(&o.OpenURL, "open-url", false, "open the approval page a --begin left (Windows)")
	if err := parse(fs, args); err != nil {
		return nil, nil, err
	}
	if o.IfNeeded && !o.Begin {
		return nil, nil, usagef("--if-needed goes with --begin")
	}
	if o.Begin && o.Force {
		// The service polls a pending approval only while it has no
		// credentials, so it would keep its current identity and never use
		// this one.
		return nil, nil, usagef("--begin cannot replace an enrolled sensor; run `episki-sensor activate --force` interactively instead")
	}
	if o.OpenURL && (o.Begin || o.Force || o.Server != "") {
		return nil, nil, usagef("--open-url takes no other flags")
	}
	cfg, err := config.Load(o.ConfigPath, env.Getenv)
	if err != nil && o.OpenURL {
		// --open-url runs as the installing user, who may not be allowed to
		// read the service's config. It needs only the state directory: the
		// environment's, else the platform default.
		cfg = &config.Config{StateDir: env.Getenv(config.EnvStateDir)}
		if cfg.StateDir == "" {
			cfg.StateDir = config.DefaultStateDir()
		}
		return o, cfg, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if o.Server == "" {
		o.Server = cfg.Server
	}
	if o.Server == "" {
		o.Server, o.Insecure = builtinServer(o.Insecure)
	}
	return o, cfg, nil
}

func cmdActivate(args []string, env Env) error {
	o, cfg, err := parseActivate(args, env)
	if err != nil {
		return err
	}
	if o.OpenURL {
		return openActivationURL(cfg.StateDir)
	}
	log := logger(cfg, env.Stderr, false)
	d := deps(env, cfg, log)

	if o.Begin && o.IfNeeded {
		if reason := activationNotNeeded(cfg, env, d); reason != "" {
			return writeJSON(env, map[string]any{"needed": false, "reason": reason})
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	startCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	p, err := sensor.StartActivation(startCtx, sensor.ActivateOptions{Server: o.Server, AllowInsecureLocalhost: o.Insecure, Force: o.Force}, d)
	cancel()
	if err != nil {
		return err
	}

	if o.Begin {
		if err := enrollsrc.SavePending(cfg.StateDir, p); err != nil {
			return fmt.Errorf("saving the pending approval: %w", err)
		}
		if err := writeActivationURL(filepath.Join(cfg.StateDir, enrollsrc.ActivationURLFileName), p.VerificationURIComplete); err != nil {
			return fmt.Errorf("saving the approval URL: %w", err)
		}
		return writeJSON(env, map[string]any{
			"needed":                    true,
			"user_code":                 p.UserCode,
			"verification_uri":          p.VerificationURI,
			"verification_uri_complete": p.VerificationURIComplete,
			"expires_at":                p.ExpiresAt,
		})
	}

	fmt.Fprintf(env.Stdout, "To connect this device to episki, open\n\n  %s\n\nsign in, and approve the device showing code %s.\nWaiting for approval (until %s; Ctrl-C to stop)...\n",
		p.VerificationURIComplete, p.UserCode, p.ExpiresAt.Local().Format("15:04"))
	host, osqv := sensor.GatherHost(ctx, d)
	interval := time.Duration(max(p.Interval, 1)) * time.Second
	for {
		select {
		case <-ctx.Done():
			return errors.New("stopped before the device was approved")
		case <-time.After(interval):
		}
		c, err := sensor.PollActivation(ctx, p, host, osqv, d)
		switch {
		case errors.Is(err, sensor.ErrActivationPending):
			continue
		case errors.Is(err, sensor.ErrActivationSlowDown):
			interval += 5 * time.Second
			continue
		case err != nil:
			return err
		}
		fmt.Fprintf(env.Stdout, "Approved. Enrolled as sensor %s on %s. The sensor service starts reporting within a minute.\n", c.SensorID, c.Server)
		return nil
	}
}

// activationNotNeeded says why a browser approval would be pointless: the
// sensor is enrolled, or a deployment key will enroll it. "" means needed.
func activationNotNeeded(cfg *config.Config, env Env, d sensor.Deps) string {
	if c, err := d.Store.Load(); err == nil && c != nil {
		return "already enrolled"
	}
	if _, err := enrollSources(cfg, env).Resolve(); !errors.Is(err, enrollsrc.ErrNone) {
		// A key, or a key source an administrator must fix: either way not
		// something a browser approval should paper over.
		return "a deployment key is configured"
	}
	return ""
}

func writeJSON(env Env, v any) error {
	enc := json.NewEncoder(env.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
