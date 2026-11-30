// Package sensor is the service loop behind `episki-sensor run`, and
// enrollment behind `episki-sensor enroll`.
//
// One cycle: (re)fetch the server config when its policy_version changed, run
// the scheduled osquery queries that are due (each through the local guard),
// rotate the secret when it is due, and check in. Failures back off with
// jitter; nothing in a cycle can end the process.
package sensor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/episki/sensor/internal/collect"
	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/hostfacts"
	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/posture"
	"github.com/episki/sensor/internal/protocol"
	"github.com/episki/sensor/internal/redact"
	"github.com/episki/sensor/internal/sqlguard"
	"github.com/episki/sensor/internal/version"
)

// QueryRunner is what the loop needs from osquery (a fake in tests).
type QueryRunner interface {
	Available() error
	Run(ctx context.Context, sql string) ([]osquery.Row, error)
	// RunAsConsoleUser runs a query the server marked run_as console_user.
	RunAsConsoleUser(ctx context.Context, sql string) ([]osquery.Row, error)
	Version(ctx context.Context) (string, error)
}

// Timing bounds.
const (
	MinCheckinInterval = time.Minute
	MinQueryInterval   = time.Minute
	notEnrolledWait    = time.Minute
	rejectedWait       = time.Hour
	disabledWait       = time.Hour
	rotateRetryWait    = time.Hour
	backoffBase        = 10 * time.Second
	backoffMax         = 30 * time.Minute
	// resultsInterval: posture results are sent when a posture query has run
	// since the last report, and at least this often otherwise, so the server
	// sees a device whose queries keep failing as current rather than silent.
	resultsInterval = time.Hour
)

// Deps are the sensor's collaborators.
type Deps struct {
	Store     creds.Store
	Runner    QueryRunner // nil or unavailable: native facts only
	Native    func() hostfacts.Native
	Config    *config.Config
	Log       *slog.Logger
	StateDir  string
	Now       func() time.Time
	Rand      func() float64
	NewClient func(origin string) *protocol.Client
	// OsqueryPath is reported in status only.
	OsqueryPath string
	// CollectFS is where collection profiles read from (nil: the real
	// filesystem). Tests point it at a temporary tree.
	CollectFS collect.ReadFS
	// CollectOS overrides this host's OS family for collection (tests).
	CollectOS string
	// HostPolicy reads the host owner's policy (zero: the platform path,
	// owned by root).
	HostPolicy collect.HostPolicyLoader
	// CollectionBudget bounds one cycle's file collection (zero:
	// DefaultCollectionBudget).
	CollectionBudget time.Duration
	// DockerRunning reports whether a Docker daemon answers on this host
	// (nil: DockerRunning, the default socket). osquery's docker tables
	// return no rows, not an error, when there is no daemon, so without this
	// a host without Docker would send an empty container list, which marks
	// every container it ever reported stale. It is asked before and after
	// the Docker queries run (docker.go).
	DockerRunning func() bool
	// Cluster, when set, makes this an in-cluster sensor (`episki-sensor
	// k8s`): the cluster is the asset, osquery and file collection are not
	// used, and each cycle also posts the node and workload sets
	// (cluster.go).
	Cluster ClusterSource
	// SelfEnroll is how a sensor without credentials enrolls itself (nil: it
	// waits for `episki-sensor enroll`).
	SelfEnroll *SelfEnrollment
}

func (d *Deps) fill() {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Native == nil {
		d.Native = hostfacts.CollectNative
	}
	if d.NewClient == nil {
		d.NewClient = protocol.NewClient
	}
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.Config == nil {
		d.Config = &config.Config{RotateIntervalHours: config.DefaultRotateIntervalHours, QueryTimeoutSeconds: config.DefaultQueryTimeoutSeconds}
	}
	if d.CollectFS == nil {
		d.CollectFS = collect.NewOSFS("")
	}
	if d.DockerRunning == nil {
		d.DockerRunning = DockerRunning
	}
}

// Sensor holds the loop's in-memory state.
type Sensor struct {
	d       Deps
	creds   *creds.Credentials
	client  *protocol.Client
	cfg     *protocol.Config
	backoff Backoff

	osqueryVersion *string
	results        hostfacts.Results // rows of the queries that feed check-in
	lastRun        map[string]time.Time
	queryState     map[string]*QueryState
	softwareDirty  bool
	// docker is the last Docker snapshot (docker.go); containersDirty says
	// it has not gone out yet.
	docker          *dockerSnapshot
	containersDirty bool
	unsaved         bool // rotated secret not yet persisted
	// unpersisted: these credentials came from an enrollment whose save
	// failed, so the store has never held them (cluster.go).
	unpersisted bool
	// Posture results (EAOS-317).
	postureDirty       bool
	lastResultsAt      time.Time
	resultsUnsupported bool
	nextRotateTry      time.Time
	state              State
	collections        map[string]*CollectionState // nil until seeded from state
	// Cluster mode (cluster.go).
	nextClusterTry time.Time
	// nextEnrollTry holds off self-enrollment after a refused key
	// (selfenroll.go).
	nextEnrollTry time.Time
	// A pending browser approval being polled (activation.go).
	activationCode     string // the device code the fields below belong to
	nextActivationPoll time.Time
	activationSlowdown time.Duration
	activationHost     *protocol.HostFacts
	activationOsquery  *string
}

// New builds a sensor.
func New(d Deps) *Sensor {
	d.fill()
	return &Sensor{
		d:          d,
		backoff:    Backoff{Base: backoffBase, Max: backoffMax, rand: d.Rand},
		results:    hostfacts.Results{},
		lastRun:    map[string]time.Time{},
		queryState: map[string]*QueryState{},
	}
}

// Run loops until ctx is done. It never returns early on errors.
func (s *Sensor) Run(ctx context.Context) error {
	s.d.Log.Info("episki-sensor starting", "version", version.Version, "osquery", s.d.OsqueryPath != "")
	for {
		wait := s.safeCycle(ctx)
		s.state.NextCheckinAt = s.d.Now().Add(wait)
		s.saveState()
		select {
		case <-ctx.Done():
			s.d.Log.Info("episki-sensor stopping")
			return nil
		case <-time.After(wait):
		}
	}
}

// safeCycle runs one cycle and turns a panic into a logged, backed-off error,
// so a bug in one cycle cannot crash-loop the service.
func (s *Sensor) safeCycle(ctx context.Context) (wait time.Duration) {
	defer func() {
		if r := recover(); r != nil {
			s.recordError(fmt.Errorf("internal error: %v", r))
			wait = s.backoff.Next()
		}
	}()
	return s.Cycle(ctx)
}

// Cycle performs one cycle and returns how long to wait before the next.
func (s *Sensor) Cycle(ctx context.Context) time.Duration {
	if s.d.Cluster != nil {
		return s.clusterCycle(ctx)
	}
	if err := s.ensureCreds(); err != nil {
		if errors.Is(err, creds.ErrNotEnrolled) {
			return s.selfEnroll(ctx, nil)
		}
		s.recordError(err)
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	if s.unsaved {
		s.persist("retrying save of rotated secret")
	}
	if s.osqueryVersion == nil {
		s.detectOsquery(ctx)
	}

	if s.cfg == nil {
		if err := s.fetchConfig(ctx); err != nil {
			return s.failure(err)
		}
	}
	s.maybeRotate(ctx)
	s.runDueQueries(ctx)

	resp, err := s.checkin(ctx)
	if err != nil {
		return s.failure(err)
	}
	s.backoff.Reset()
	s.state.CredentialsRejected = false
	s.state.LastError = ""
	s.maybeReportResults(ctx)
	if resp.PolicyVersion != "" && s.cfg != nil && resp.PolicyVersion != s.cfg.PolicyVersion {
		s.d.Log.Info("server policy changed; refetching config", "policy_version", resp.PolicyVersion)
		s.cfg = nil
		return Jitter(5*time.Second, 0.5, s.d.Rand)
	}
	// File collection runs after a check-in under an unchanged policy, so a
	// profile an admin just removed is never run from a stale config.
	s.runDueCollections(ctx)
	next := time.Duration(resp.NextCheckinSeconds) * time.Second
	if next <= 0 && s.cfg != nil {
		next = time.Duration(s.cfg.CheckinIntervalSeconds) * time.Second
	}
	return Jitter(s.interval(next), 0.1, s.d.Rand)
}

func (s *Sensor) interval(server time.Duration) time.Duration {
	if server < MinCheckinInterval {
		server = MinCheckinInterval
	}
	if max := time.Duration(config.MaxCheckinIntervalSeconds) * time.Second; server > max {
		server = max
	}
	return s.d.Config.EffectiveCheckinInterval(server)
}

func (s *Sensor) failure(err error) time.Duration {
	s.recordError(err)
	switch {
	case protocol.IsUnauthorized(err):
		s.state.CredentialsRejected = true
		s.d.Log.Error("the server rejected this sensor's credentials (revoked in episki?); re-enroll with a new token", "sensor_id", s.creds.SensorID)
		// ensureCreds re-reads the store every cycle, so a re-enrollment is
		// picked up without a restart.
		s.cfg = nil
		return Jitter(rejectedWait, 0.2, s.d.Rand)
	case protocol.IsNotFound(err):
		s.d.Log.Error("the sensor API is not available for this sensor's workspace (feature not enabled?)")
		s.cfg = nil
		return Jitter(disabledWait, 0.2, s.d.Rand)
	case protocol.IsRetryable(err):
		return s.backoff.Next()
	default:
		// A 4xx that retrying will not fix (a 400 means this build and the
		// server disagree). Do not hammer; wait out a normal interval.
		return Jitter(s.interval(15*time.Minute), 0.1, s.d.Rand)
	}
}

func (s *Sensor) recordError(err error) {
	s.d.Log.Warn("cycle failed", "err", err, "failures", s.backoff.Failures())
	// Status shows it and state.json keeps it: never a credential, even one
	// quoted by an error (a malformed enrollment file, say).
	s.state.LastError = redact.String(err.Error())
	s.state.LastErrorAt = s.d.Now()
}

// ensureCreds reads the stored identity at the start of every cycle and
// reconciles it with the one in memory, so that credentials deleted
// (`uninstall-credentials`) or replaced (`enroll --force`) while the service
// runs take effect at the next cycle boundary:
//
//   - deleted: the identity, its config and its results are dropped, and the
//     sensor waits for an enrollment. Nothing it does later recreates the
//     file, so an uninstall is not undone by the next rotation;
//   - replaced: the new identity is adopted and everything derived from the
//     old one is reset;
//   - behind memory only because a save failed (s.unsaved, same sensor): the
//     in-memory copy, which holds a rotated secret the server now expects, is
//     kept and the save is retried;
//   - unreadable or refused (corrupt, wrong owner or mode): the cycle does
//     not run, and the in-memory copy is kept for the next attempt.
func (s *Sensor) ensureCreds() error {
	c, err := s.d.Store.Load()
	if s.creds != nil && s.unpersisted && err != nil {
		// Enrolled, but the credentials never reached the store: the copy in
		// memory is the only one. Keep it (the caller retries the save) rather
		// than read the empty store as an uninstall and enroll again.
		return nil
	}
	if s.creds != nil {
		switch {
		case err == nil && sameStoredCreds(c, s.creds):
			return nil
		case err == nil && s.unsaved && c.Server == s.creds.Server && c.SensorID == s.creds.SensorID:
			return nil
		case errors.Is(err, creds.ErrNotEnrolled):
			s.d.Log.Warn("stored credentials were removed; dropping this sensor's identity", "sensor_id", s.creds.SensorID)
			s.forgetIdentity()
			return err
		case err != nil:
			return fmt.Errorf("re-reading stored credentials: %w", err)
		default:
			s.d.Log.Warn("stored credentials were replaced; adopting them", "previous_sensor_id", s.creds.SensorID, "sensor_id", c.SensorID)
			s.forgetIdentity()
		}
	}
	if err != nil {
		return err
	}
	origin, err := protocol.ValidateServer(c.Server, c.AllowInsecureLocalhost)
	if err != nil {
		return fmt.Errorf("stored server is not acceptable: %w", err)
	}
	s.creds, s.client = c, s.d.NewClient(origin)
	s.state.Server, s.state.SensorID = origin, c.SensorID
	return nil
}

// sameStoredCreds reports whether two copies hold the same identity and
// secrets (timestamps aside, which a JSON round trip may re-encode).
func sameStoredCreds(a, b *creds.Credentials) bool {
	return a.Server == b.Server && a.AllowInsecureLocalhost == b.AllowInsecureLocalhost &&
		a.SensorID == b.SensorID && a.Secret == b.Secret &&
		a.PendingSecret == b.PendingSecret && a.PreviousSecret == b.PreviousSecret
}

// forgetIdentity drops the identity and everything derived from it: the
// server config, query results, query and collection schedule state, and any
// unsaved secret. Collection state is emptied, not unset, so the state file
// (the old identity's) does not seed it again.
func (s *Sensor) forgetIdentity() {
	s.creds, s.client, s.cfg = nil, nil, nil
	s.results = hostfacts.Results{}
	s.lastRun = map[string]time.Time{}
	s.queryState = map[string]*QueryState{}
	s.collections = map[string]*CollectionState{}
	s.softwareDirty, s.unsaved, s.unpersisted = false, false, false
	s.state.CredentialsUnsaved = false
	s.dropDockerSnapshot()
	s.nextRotateTry, s.nextClusterTry = time.Time{}, time.Time{}
	s.backoff.Reset()
	s.state.Server, s.state.SensorID, s.state.PolicyVersion = "", "", ""
	s.state.CredentialsRejected = false
}

func (s *Sensor) detectOsquery(ctx context.Context) {
	empty := ""
	s.osqueryVersion = &empty
	s.state.OsqueryPath = s.d.OsqueryPath
	if s.d.Runner == nil {
		s.state.OsqueryError = osquery.ErrUnavailable.Error()
		return
	}
	if err := s.d.Runner.Available(); err != nil {
		s.state.OsqueryError = err.Error()
		s.d.Log.Warn("osquery unavailable; reporting native host facts only", "err", err)
		return
	}
	v, err := s.d.Runner.Version(ctx)
	if err != nil {
		s.state.OsqueryError = err.Error()
		s.d.Log.Warn("osqueryi did not report a version; reporting native host facts only", "err", err)
		return
	}
	s.osqueryVersion = &v
	s.state.OsqueryVersion, s.state.OsqueryError = v, ""
}

func (s *Sensor) osqueryOK() bool { return s.osqueryVersion != nil && *s.osqueryVersion != "" }

// withAuth calls fn with the current secret and, on a 401, with the pending
// and then the previous secret. It is the one place that decides which stored
// secret is the live one:
//
//   - current works: drop a previous secret kept since a rotation (the new
//     one is now proven);
//   - current is rejected, pending works: a rotation committed but its
//     response was lost and the old secret's grace window has passed; promote
//     pending;
//   - current is rejected, previous (inside its grace window) works: the
//     rotation did not take; revert to previous.
func (s *Sensor) withAuth(fn func(secret string) error) error {
	err := fn(s.creds.Secret)
	if err == nil {
		if s.creds.PreviousSecret != "" {
			s.d.Log.Info("rotated secret confirmed; dropping the previous one")
			s.creds.PreviousSecret, s.creds.PreviousValidUntil = "", time.Time{}
			s.persist("confirming rotated secret")
		}
		return nil
	}
	if !protocol.IsUnauthorized(err) {
		return err
	}
	if s.creds.PendingSecret != "" {
		if perr := fn(s.creds.PendingSecret); perr == nil {
			s.d.Log.Warn("current secret rejected but the pending one works (a rotation response was lost); promoting it")
			s.creds.Secret = s.creds.PendingSecret
			s.creds.PendingSecret, s.creds.PendingSince = "", time.Time{}
			s.creds.PreviousSecret, s.creds.PreviousValidUntil = "", time.Time{}
			s.creds.RotatedAt = s.d.Now()
			s.state.LastRotatedAt = s.creds.RotatedAt
			s.persist("promoting pending secret")
			return nil
		}
	}
	if s.creds.PreviousSecret == "" || s.d.Now().After(s.creds.PreviousValidUntil) {
		return err
	}
	if perr := fn(s.creds.PreviousSecret); perr != nil {
		return err
	}
	s.d.Log.Warn("rotated secret was rejected but the previous one works; reverting")
	s.creds.Secret, s.creds.PreviousSecret, s.creds.PreviousValidUntil = s.creds.PreviousSecret, "", time.Time{}
	s.persist("reverting rotation")
	return nil
}

func (s *Sensor) persist(why string) {
	if err := s.d.Store.Save(s.creds); err != nil {
		s.unsaved = true
		s.state.CredentialsUnsaved = true
		s.d.Log.Error("could not save credentials; keeping them in memory and retrying", "why", why, "err", err)
		return
	}
	s.unsaved, s.unpersisted = false, false
	s.state.CredentialsUnsaved = false
}

func (s *Sensor) fetchConfig(ctx context.Context) error {
	var cfg *protocol.Config
	err := s.withAuth(func(secret string) error {
		var e error
		cfg, e = s.client.Config(ctx, secret)
		return e
	})
	if err != nil {
		return fmt.Errorf("fetching config: %w", err)
	}
	if cfg.SensorID != "" && cfg.SensorID != s.creds.SensorID {
		s.d.Log.Warn("server config names a different sensor id", "stored", s.creds.SensorID, "server", cfg.SensorID)
	}
	s.cfg = cfg
	s.state.PolicyVersion = cfg.PolicyVersion
	// A changed config may come from an upgraded server that now takes gzip.
	s.client.ResetCompression()
	// Nor is a Docker snapshot taken under the old schedule sent under the
	// new one: the Docker queries run again this cycle.
	s.dropDockerSnapshot()
	// A new config may come with a server that now takes results.
	s.resultsUnsupported, s.state.ResultsUnsupported = false, false
	s.postureDirty = true
	if err := writeJSON(s.d.StateDir, configFile, cfg); err != nil {
		s.d.Log.Debug("could not cache server config", "err", err)
	}
	s.d.Log.Info("config loaded", "policy_version", cfg.PolicyVersion, "queries", len(cfg.Osquery.Schedule), "collection_profiles", len(cfg.CollectionProfiles))
	return nil
}

// maybeRotate replaces the secret when it is due, or finishes a rotation a
// previous cycle (or process) started.
//
// The replacement is generated here and saved as PendingSecret BEFORE the
// server hears of it, then sent as next_secret. Whatever happens to the
// response, the sensor therefore holds every secret the server might now
// consider current: a lost response is retried next cycle with the same
// next_secret (the server confirms it without a change while the old secret
// is inside its grace window), and after the window withAuth finds that the
// pending secret works and promotes it.
func (s *Sensor) maybeRotate(ctx context.Context) {
	now := s.d.Now()
	if now.Before(s.nextRotateTry) {
		return
	}
	if s.creds.PendingSecret == "" {
		last := s.creds.RotatedAt
		if last.IsZero() {
			last = s.creds.EnrolledAt
		}
		if now.Sub(last) < s.d.Config.RotateInterval() || s.creds.PreviousSecret != "" {
			return
		}
		next, err := protocol.NewSensorSecret()
		if err != nil {
			s.d.Log.Error("could not generate a secret; rotation skipped", "err", err)
			s.nextRotateTry = now.Add(rotateRetryWait)
			return
		}
		updated := *s.creds
		updated.PendingSecret, updated.PendingSince = next, now
		if err := s.d.Store.Save(&updated); err != nil {
			// Never ask the server to switch to a secret that is not on disk.
			s.d.Log.Error("could not save the pending secret; rotation skipped", "err", err)
			s.nextRotateTry = now.Add(rotateRetryWait)
			return
		}
		s.creds = &updated
	} else {
		s.d.Log.Info("resuming an unfinished rotation", "pending_since", s.creds.PendingSince)
	}

	resp, err := s.client.Rotate(ctx, s.creds.Secret, s.creds.PendingSecret)
	if err != nil {
		switch {
		case protocol.IsUnauthorized(err):
			// The old secret is past its grace window; the next authenticated
			// call tries the pending secret (withAuth).
			s.d.Log.Warn("rotation retry rejected; will try the pending secret", "err", err)
		case protocol.IsRotateRequiresCurrent(err):
			// The server's current secret is neither ours nor the pending one:
			// something else rotated it. The pending secret is useless.
			s.d.Log.Error("server refused the rotation: the stored secret is not current and the pending one was not adopted", "err", err)
			s.creds.PendingSecret, s.creds.PendingSince = "", time.Time{}
			s.persist("discarding pending secret")
			s.nextRotateTry = now.Add(rotateRetryWait)
		case protocol.IsRetryable(err):
			s.d.Log.Warn("rotation failed or its response was lost; keeping the pending secret and retrying next cycle", "err", err)
		default:
			s.d.Log.Warn("rotation failed; will retry", "err", err)
			s.nextRotateTry = now.Add(rotateRetryWait)
		}
		return
	}
	until, perr := time.Parse(time.RFC3339Nano, resp.PreviousValidUntil)
	if perr != nil {
		until = now.Add(10 * time.Minute)
	}
	s.creds.PreviousSecret, s.creds.PreviousValidUntil = s.creds.Secret, until
	s.creds.Secret, s.creds.RotatedAt = resp.Secret, now
	s.creds.PendingSecret, s.creds.PendingSince = "", time.Time{}
	s.state.LastRotatedAt = now
	s.persist("rotation")
	s.d.Log.Info("secret rotated; previous secret kept until the new one is confirmed", "previous_valid_until", until)
}

// runDueQueries runs every scheduled query for this platform whose interval
// has elapsed. Rows of queries that feed the check-in are kept; for the rest
// only a row count is kept.
func (s *Sensor) runDueQueries(ctx context.Context) {
	if s.cfg == nil {
		return
	}
	now := s.d.Now()
	seen := map[string]bool{}
	for _, q := range s.cfg.Osquery.Schedule {
		seen[q.Name] = true
		if hostfacts.IsDockerQuery(q.Name) {
			continue // run together, in runDocker
		}
		qs, ok := s.runnable(q)
		if !ok {
			continue
		}
		if !s.due(q, now) {
			continue
		}
		rows, err := s.runQuery(ctx, q)
		qs.LastRun = now
		isPosture := posture.IsPostureQuery(hostfacts.OsqueryPlatform(), q.Name)
		if isPosture {
			s.postureDirty = true
		}
		if err != nil {
			qs.Error = err.Error()
			delete(s.lastRun, q.Name) // retry next cycle
			s.d.Log.Warn("query failed", "name", q.Name, "err", err)
			continue
		}
		s.lastRun[q.Name] = now
		qs.Error, qs.Rows = "", len(rows)
		if isPosture {
			s.results[q.Name] = rows
		}
		if feedsCheckin(q.Name) {
			s.results[q.Name] = rows
			if hostfacts.IsSoftwareQuery(q.Name) {
				s.softwareDirty = true
			}
		}
	}
	s.runDocker(ctx, now)
	for name := range s.queryState {
		if !seen[name] {
			delete(s.queryState, name)
			delete(s.lastRun, name)
			delete(s.results, name)
		}
	}
}

// CheckRunAs decides whether a query's run_as can be honoured on platform:
// the sensor's own account (""), or the console user on macOS. Anything else
// is refused rather than run as the sensor, so a newer server's intent is
// never silently widened by an older sensor.
func CheckRunAs(runAs, platform string) error {
	switch {
	case runAs == "":
		return nil
	case runAs == protocol.RunAsConsoleUser && platform == posture.Darwin:
		return nil
	case runAs == protocol.RunAsConsoleUser:
		return fmt.Errorf("run_as %q is supported on macOS only", runAs)
	}
	return fmt.Errorf("unknown run_as %q", runAs)
}

// runQuery runs q as its run_as says (runnable has refused any other value).
// A console_user query with nobody logged in ran and returned nothing: there
// is no user's setting to read, which the check that reads it reports.
func (s *Sensor) runQuery(ctx context.Context, q protocol.ScheduledQuery) ([]osquery.Row, error) {
	if q.RunAs != protocol.RunAsConsoleUser {
		return s.d.Runner.Run(ctx, q.Query)
	}
	rows, err := s.d.Runner.RunAsConsoleUser(ctx, q.Query)
	if errors.Is(err, osquery.ErrNoConsoleUser) {
		return []osquery.Row{}, nil
	}
	return rows, err
}

// runnable records q's state and reports whether it may run here now: its
// platform matches, its run_as is one this sensor knows, the local guard
// allows it and osquery is available.
func (s *Sensor) runnable(q protocol.ScheduledQuery) (*QueryState, bool) {
	qs := s.queryState[q.Name]
	if qs == nil {
		qs = &QueryState{Name: q.Name}
		s.queryState[q.Name] = qs
	}
	if !hostfacts.PlatformMatches(q.Platform) {
		qs.Skipped = "platform " + q.Platform
		return qs, false
	}
	if err := CheckRunAs(q.RunAs, hostfacts.OsqueryPlatform()); err != nil {
		if qs.Refused == "" {
			s.d.Log.Warn("refusing server query", "name", q.Name, "reason", err)
		}
		qs.Refused = err.Error()
		return qs, false
	}
	if err := sqlguard.Check(q.Query); err != nil {
		if qs.Refused == "" {
			s.d.Log.Warn("refusing server query", "name", q.Name, "reason", err)
		}
		qs.Refused = err.Error()
		return qs, false
	}
	qs.Refused, qs.Skipped = "", ""
	if !s.osqueryOK() {
		qs.Skipped = "osquery unavailable"
		return qs, false
	}
	return qs, true
}

// due reports whether q's interval has elapsed since its last good run.
func (s *Sensor) due(q protocol.ScheduledQuery, now time.Time) bool {
	interval := time.Duration(q.Interval) * time.Second
	if interval < MinQueryInterval {
		interval = MinQueryInterval
	}
	last, ok := s.lastRun[q.Name]
	return !ok || now.Sub(last) >= interval
}

func feedsCheckin(name string) bool {
	switch name {
	case hostfacts.QSystemInfo, hostfacts.QOSVersion, hostfacts.QInterfaceAddresses, hostfacts.QInterfaceDetails:
		return true
	}
	return hostfacts.IsSoftwareQuery(name)
}

// softwareReady: every software query that applies here has a fresh,
// successful result. Anything less would send a partial list, and a list
// replaces the full set server-side. A query the local guard refused counts
// as missing, not as absent: skipping it would let the other queries' rows
// stand in for the whole inventory.
func (s *Sensor) softwareReady() bool {
	if !s.softwareDirty || !s.osqueryOK() || s.cfg == nil {
		return false
	}
	found := false
	for _, q := range s.cfg.Osquery.Schedule {
		if !hostfacts.IsSoftwareQuery(q.Name) || !hostfacts.PlatformMatches(q.Platform) {
			continue
		}
		qs := s.queryState[q.Name]
		if qs == nil || qs.Refused != "" || qs.Error != "" {
			return false
		}
		if _, ok := s.results[q.Name]; !ok {
			return false
		}
		found = true
	}
	return found
}

func strPtr(s string) *string { return &s }

func (s *Sensor) checkin(ctx context.Context) (*protocol.CheckinResponse, error) {
	req := protocol.CheckinRequest{
		Host:          hostfacts.Facts(s.results, s.d.Native(), s.creds.HardwareUUID),
		SensorVersion: strPtr(version.Version),
	}
	if s.osqueryOK() {
		req.OsqueryVersion = s.osqueryVersion
	}
	if req.Host.HardwareUUID == "" {
		return nil, errors.New("no hardware identity available; re-enroll")
	}
	sending := s.softwareReady()
	if sending {
		sw, truncated := hostfacts.Software(s.results)
		if truncated {
			s.d.Log.Warn("software list truncated to the server's limit", "limit", protocol.MaxSoftware)
		}
		req.Software = &sw
	}
	if s.containersDirty {
		req.Containers = s.containers()
	}
	sendingContainers := req.Containers != nil

	resp, err := s.sendCheckin(ctx, req)
	if err != nil && (sending || sendingContainers) && protocol.IsPayloadTooLarge(err) {
		s.d.Log.Warn("check-in too large for the server; checking in without the software and container lists this time", "software", sending, "containers", sendingContainers)
		req.Software, req.Containers = nil, nil
		sending, sendingContainers = false, false
		// Try again when the queries next run.
		s.softwareDirty, s.containersDirty = false, false
		resp, err = s.sendCheckin(ctx, req)
	}
	if err != nil {
		return nil, fmt.Errorf("check-in: %w", err)
	}
	now := s.d.Now()
	s.state.LastCheckinAt = now
	if sending {
		s.softwareDirty = false
		s.state.LastSoftwareSentAt = now
		s.state.LastSoftwareCount = len(*req.Software)
	}
	if sendingContainers {
		s.containersDirty = false
		s.state.LastContainersSentAt = now
		s.state.LastContainerCount = len(*req.Containers)
	}
	s.d.Log.Info("checked in", "software_sent", sending, "containers_sent", sendingContainers, "osquery", s.osqueryOK())
	return resp, nil
}

// sendCheckin posts one check-in under withAuth.
func (s *Sensor) sendCheckin(ctx context.Context, req protocol.CheckinRequest) (*protocol.CheckinResponse, error) {
	var resp *protocol.CheckinResponse
	err := s.withAuth(func(secret string) error {
		var e error
		resp, e = s.client.Checkin(ctx, secret, req)
		return e
	})
	s.noteCompression()
	return resp, err
}

// noteCompression records, and logs once, that the server refused gzip and
// large bodies now go out uncompressed.
func (s *Sensor) noteCompression() {
	refused := s.client.CompressionRefused()
	if refused && !s.state.CompressionRefused {
		s.d.Log.Warn("the server does not accept gzip bodies; sending them uncompressed (an older episki)")
	}
	s.state.CompressionRefused = refused
}

func (s *Sensor) saveState() {
	s.state.UpdatedAt = s.d.Now()
	s.state.SensorVersion = version.Version
	s.state.Queries = s.state.Queries[:0]
	for _, qs := range s.queryState {
		s.state.Queries = append(s.state.Queries, *qs)
	}
	sort.Slice(s.state.Queries, func(i, j int) bool { return s.state.Queries[i].Name < s.state.Queries[j].Name })
	if s.collections != nil {
		s.state.Collections = s.collectionStates()
	}
	if err := writeJSON(s.d.StateDir, stateFile, s.state); err != nil {
		s.d.Log.Debug("could not write state", "err", err)
	}
}

// SaveState writes the status file (tests and the CLI's one-shot paths).
func (s *Sensor) SaveState() { s.saveState() }

// postureInputs is what the posture evaluator needs about each query a check
// reads on this platform: the latest rows, or why there are none. A query the
// server's schedule does not carry is left out (the check reports an error
// naming it).
func (s *Sensor) postureInputs(platform string) posture.Inputs {
	scheduled := map[string]bool{}
	for _, q := range s.cfg.Osquery.Schedule {
		if hostfacts.PlatformMatches(q.Platform) {
			scheduled[q.Name] = true
		}
	}
	in := posture.Inputs{}
	for _, name := range posture.QueriesFor(platform) {
		if !scheduled[name] {
			continue
		}
		q := posture.Query{}
		qs := s.queryState[name]
		switch {
		case qs != nil && qs.Refused != "":
			q.Err = "refused by the local guard: " + qs.Refused
		case qs != nil && qs.Skipped != "":
			q.Err = qs.Skipped
		case qs != nil && qs.Error != "":
			q.Err = qs.Error
		}
		if rows, ok := s.results[name]; ok && q.Err == "" {
			q.Rows, q.Ran, q.At = rows, true, s.lastRun[name]
		}
		in[name] = q
	}
	return in
}

// maybeReportResults evaluates the posture checks and posts them, when a
// posture query ran since the last report or resultsInterval has passed. It
// never fails the cycle: the check-in already succeeded, and a report that
// does not go out is retried on the next cycle.
func (s *Sensor) maybeReportResults(ctx context.Context) {
	if s.cfg == nil || s.resultsUnsupported {
		return
	}
	now := s.d.Now()
	if !s.postureDirty && !s.lastResultsAt.IsZero() && now.Sub(s.lastResultsAt) < resultsInterval {
		return
	}
	platform := hostfacts.OsqueryPlatform()
	evaluated := posture.Evaluate(platform, s.postureInputs(platform), now)
	if len(evaluated) == 0 {
		return
	}
	req := protocol.ResultsRequest{PolicyVersion: s.cfg.PolicyVersion}
	counts := map[string]int{}
	for _, r := range evaluated {
		item := protocol.CheckResult{CheckID: r.CheckID, Status: r.Status, Observed: cleanObserved(r.Observed)}
		if r.Details != "" {
			d := r.Details
			if len(d) > protocol.MaxResultDetails {
				d = d[:protocol.MaxResultDetails]
			}
			item.Details = &d
		}
		if !r.ObservedAt.IsZero() {
			item.ObservedAt = r.ObservedAt.UTC().Format(time.RFC3339)
		}
		req.Results = append(req.Results, item)
		counts[r.Status]++
	}
	var resp *protocol.ResultsResponse
	err := s.withAuth(func(secret string) error {
		var e error
		resp, e = s.client.Results(ctx, secret, req)
		return e
	})
	switch {
	case err == nil:
		s.postureDirty, s.lastResultsAt = false, now
		s.state.LastResultsAt, s.state.LastResultsCounts = now, counts
		if len(resp.Ignored) > 0 {
			s.d.Log.Info("the server does not know some posture checks this sensor reports", "ignored", resp.Ignored)
		}
		s.d.Log.Info("posture results sent", "accepted", resp.Accepted, "pass", counts[posture.Pass], "fail", counts[posture.Fail], "error", counts[posture.Error])
	case protocol.IsResultsNotImplemented(err):
		// An older server. Asked again when its config changes.
		s.resultsUnsupported, s.state.ResultsUnsupported = true, true
		s.d.Log.Info("the server does not accept posture results yet; not sending them until its config changes")
	default:
		s.d.Log.Warn("posture results not sent; retrying next cycle", "err", err)
	}
}

// cleanObserved drops facts the server would refuse (nulls, nested objects):
// it takes numbers, booleans, strings and string lists.
func cleanObserved(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := map[string]any{}
	for k, v := range in {
		switch t := v.(type) {
		case string:
			if len(t) > 200 {
				t = t[:200]
			}
			out[k] = t
		case bool, int, int64, float64:
			out[k] = t
		case []string:
			out[k] = t
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
