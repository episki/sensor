package sensor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"time"

	"github.com/episki/sensor/internal/collect"
	"github.com/episki/sensor/internal/protocol"
)

// MinCollectionInterval floors a profile's interval.
const MinCollectionInterval = 5 * time.Minute

// Collection runs inside Cycle, so they are bounded in time: check-ins,
// rotation and state saves wait for them.
const (
	// DefaultCollectionBudget is how long one cycle's collection runs may
	// take. When it is used up, the run in progress stops uploading (the rest
	// of its files are skipped and it is reported) and no further profile
	// starts this cycle; those stay due for the next one.
	DefaultCollectionBudget = 5 * time.Minute
	// collectionReportTimeout bounds the report of a run, sent even when the
	// budget is used up.
	collectionReportTimeout = 30 * time.Second
	// maxUploadOutage: this many upload failures in a row that retrying could
	// fix (network, 5xx) stop the run; the server is unreachable.
	maxUploadOutage = 3
)

// Skip details for files a run stopped before reaching.
const (
	detailStopped        = "stopped"
	detailBudgetUsed     = "stopped: this cycle's collection time budget is used up"
	detailUploadsFailing = "stopped: uploads are failing"
)

// CollectionState summarises one profile's last run, for `status`. Counts and
// timestamps only, never file contents.
type CollectionState struct {
	ProfileID  string    `json:"profile_id"`
	Name       string    `json:"name"`
	LastRunAt  time.Time `json:"last_run_at,omitzero"`
	Collected  int       `json:"collected"`
	Unchanged  int       `json:"unchanged"`
	Skipped    int       `json:"skipped"`
	HostPolicy string    `json:"host_policy,omitempty"`
	Error      string    `json:"error,omitempty"`
	Ignored    string    `json:"ignored,omitempty"`
}

// collectOS is this host's OS family as profiles name it, "" when file
// collection is not supported here.
func (s *Sensor) collectOS() string {
	if s.d.CollectOS != "" {
		return s.d.CollectOS
	}
	switch runtime.GOOS {
	case "linux":
		return collect.Linux
	case "darwin":
		return collect.MacOS
	case "windows":
		return collect.Windows
	}
	return ""
}

// seedCollections loads each profile's last run from the state file, once, so
// a restart does not re-collect everything at once. Only runs this sensor
// made count: a state file from another identity (another sensor id or
// server) seeds nothing.
func (s *Sensor) seedCollections() {
	if s.collections != nil {
		return
	}
	s.collections = map[string]*CollectionState{}
	st, err := LoadState(s.d.StateDir)
	if err != nil || st.SensorID == "" || st.SensorID != s.state.SensorID || st.Server != s.state.Server {
		return
	}
	for _, c := range st.Collections {
		s.collections[c.ProfileID] = &c
	}
}

// protected is what no profile may collect: this sensor's state directory
// (credentials, their rotation temp files, state, cached server config,
// osquery's work directory, logs), its credentials store and its config
// file, wherever they are configured, as found and resolved.
func (s *Sensor) protected() collect.Protected {
	var paths []string
	if s.d.StateDir != "" {
		if abs, err := filepath.Abs(s.d.StateDir); err == nil {
			paths = append(paths, abs)
		}
	}
	if loc := s.d.Store.Location(); filepath.IsAbs(loc) {
		paths = append(paths, loc)
	}
	if s.d.Config != nil && filepath.IsAbs(s.d.Config.Path) {
		paths = append(paths, s.d.Config.Path)
	}
	return collect.NewProtected(s.d.CollectFS, s.collectOS(), paths...)
}

func (s *Sensor) collectionBudget() time.Duration {
	if s.d.CollectionBudget > 0 {
		return s.d.CollectionBudget
	}
	return DefaultCollectionBudget
}

// runDueCollections runs every collection profile whose interval has elapsed,
// one after another, within the cycle's collection budget: the first due
// profile always starts, later ones only while budget is left. Nothing here
// can fail the cycle: a run that goes wrong is logged and reported, and the
// next one is due on schedule.
func (s *Sensor) runDueCollections(ctx context.Context) {
	if s.cfg == nil {
		return
	}
	s.seedCollections()
	seen := map[string]bool{}
	osName := s.collectOS()
	now := s.d.Now()
	budget, cancel := context.WithTimeout(ctx, s.collectionBudget())
	defer cancel()
	started := false
	var host *collect.HostPolicy
	var protected collect.Protected
	hostLoaded := false
	for _, p := range s.cfg.CollectionProfiles {
		if p.ID == "" || seen[p.ID] {
			continue
		}
		seen[p.ID] = true
		cs := s.collections[p.ID]
		if cs == nil {
			cs = &CollectionState{ProfileID: p.ID}
			s.collections[p.ID] = cs
		}
		cs.Name = p.Name
		if osName == "" || p.OSFamily != osName {
			cs.Ignored = "profile is for " + p.OSFamily
			continue
		}
		cs.Ignored = ""
		interval := time.Duration(p.IntervalSeconds) * time.Second
		if interval < MinCollectionInterval {
			interval = MinCollectionInterval
		}
		if !cs.LastRunAt.IsZero() && now.Sub(cs.LastRunAt) < interval && !now.Before(cs.LastRunAt) {
			continue
		}
		if started && budgetUsed(budget) {
			continue // still due; it runs next cycle
		}
		started = true
		if !hostLoaded {
			// Read once per cycle, so an edit takes effect on the next run.
			var st string
			host, st = s.d.HostPolicy.Load()
			hostLoaded = true
			if st == collect.HostPolicyInvalid {
				s.d.Log.Warn("host policy is invalid; collecting nothing until it is fixed", "path", s.hostPolicyPath(), "reason", host.Detail)
			}
			protected = s.protected()
		}
		gone := s.runProfile(ctx, budget, p, osName, host, protected, cs)
		cs.LastRunAt = now
		if gone {
			// A profile was removed mid-run: refetch the config next cycle.
			s.cfg = nil
			return
		}
	}
	for id := range s.collections {
		if !seen[id] {
			delete(s.collections, id)
		}
	}
}

func (s *Sensor) hostPolicyPath() string {
	if s.d.HostPolicy.Path != "" {
		return s.d.HostPolicy.Path
	}
	return collect.DefaultHostPolicyPath()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// runProfile runs one profile and reports it. Files are read and filed under
// budget; once it is done (or uploads keep failing) the rest are skipped. The
// report goes out under ctx, so a run stopped by its budget is still
// reported. It returns true when the server says the profile no longer
// applies.
func (s *Sensor) runProfile(ctx, budget context.Context, p protocol.CollectionProfile, osName string, host *collect.HostPolicy, protected collect.Protected, cs *CollectionState) bool {
	started := s.d.Now()
	patterns := collect.Patterns{Allow: p.Allow, Deny: p.Deny}
	plan := collect.PlanRun(s.d.CollectFS, osName, patterns, host, collect.DefaultLimits, protected)
	report := protocol.CollectionReport{
		ProfileID:  p.ID,
		StartedAt:  started.UTC().Format(time.RFC3339Nano),
		HostPolicy: collect.Status(host, osName),
		Collected:  []protocol.CollectedFile{},
	}
	if s.cfg.PolicyVersion != "" {
		report.PolicyVersion = strPtr(s.cfg.PolicyVersion)
	}
	skipped := make([]collect.Skip, 0, len(plan.Skipped))
	skipped = append(skipped, plan.Skipped...)
	unchanged := 0
	outage := 0

	for _, c := range plan.Collect {
		if stop := stopDetail(ctx, budget, outage); stop != "" {
			skipped = append(skipped, collect.Skip{Path: c.Path, Reason: collect.ReasonUploadFailed, Detail: stop})
			continue
		}
		file, skip, err := s.collectOne(budget, p, c)
		if protocol.IsRetryable(err) {
			outage++
		} else {
			outage = 0
		}
		if err != nil {
			if protocol.IsCollectionProfileNotFound(err) {
				// The profile was removed: drop the run, the next config has
				// it gone.
				s.d.Log.Info("collection profile no longer applies; stopping its run", "profile", p.ID)
				cs.Error = "profile no longer applies"
				return true
			}
			s.d.Log.Warn("could not file a collected file", "profile", p.ID, "path", c.Path, "err", err)
		}
		if skip != nil {
			skipped = append(skipped, *skip)
			continue
		}
		if file.Outcome == "unchanged" {
			unchanged++
		}
		report.Collected = append(report.Collected, file)
	}

	report.SkippedTotal = len(skipped)
	report.Skipped = make([]protocol.SkippedFile, 0, min(len(skipped), protocol.MaxReportSkipped))
	for _, sk := range skipped[:min(len(skipped), protocol.MaxReportSkipped)] {
		report.Skipped = append(report.Skipped, protocol.SkippedFile{
			Path: truncate(sk.Path, protocol.MaxCollectionPath), Reason: sk.Reason,
			RealPath: truncate(sk.RealPath, protocol.MaxCollectionPath), Pattern: sk.Pattern,
			Detail: truncate(sk.Detail, protocol.MaxSkipDetail),
		})
	}
	report.FinishedAt = s.d.Now().UTC().Format(time.RFC3339Nano)

	cs.Collected, cs.Unchanged, cs.Skipped, cs.HostPolicy, cs.Error = len(report.Collected), unchanged, len(skipped), report.HostPolicy, ""
	reportCtx, cancel := context.WithTimeout(ctx, collectionReportTimeout)
	defer cancel()
	err := s.withAuth(func(secret string) error {
		_, e := s.client.ReportCollection(reportCtx, secret, report)
		return e
	})
	switch {
	case err == nil:
	case protocol.IsCollectionProfileNotFound(err):
		cs.Error = "profile no longer applies"
		s.d.Log.Info("collection profile removed before its run was reported; dropping the report", "profile", p.ID)
		return true
	default:
		cs.Error = err.Error()
		s.d.Log.Warn("could not report a collection run", "profile", p.ID, "err", err)
	}
	s.d.Log.Info("collection run", "profile", p.ID, "collected", cs.Collected, "unchanged", unchanged, "skipped", cs.Skipped, "host_policy", report.HostPolicy)
	return false
}

// budgetUsed reports whether the collection budget is spent: its context is
// done, or its deadline has passed and the timer that cancels it has not
// fired yet. Err() alone lags the deadline by the timer's resolution (up to
// ~15 ms on Windows), and in that window a file was attempted and failed with
// "context deadline exceeded" instead of being skipped as budget used.
func budgetUsed(budget context.Context) bool {
	if budget.Err() != nil {
		return true
	}
	dl, ok := budget.Deadline()
	return ok && !time.Now().Before(dl)
}

// stopDetail says why a run stops before its next file ("" to go on).
func stopDetail(ctx, budget context.Context, outage int) string {
	switch {
	case ctx.Err() != nil:
		return detailStopped
	case budgetUsed(budget):
		return detailBudgetUsed
	case outage >= maxUploadOutage:
		return detailUploadsFailing
	}
	return ""
}

// collectOne reads one planned file and files it: prepare, upload (unless the
// server already holds the bytes), complete. It returns the collected file, or
// a skip, and the error behind an upload_failed skip.
func (s *Sensor) collectOne(ctx context.Context, p protocol.CollectionProfile, c collect.Candidate) (protocol.CollectedFile, *collect.Skip, error) {
	rp := ""
	if c.RealPath != c.Path {
		rp = c.RealPath
	}
	skip := func(reason, detail string) *collect.Skip {
		return &collect.Skip{Path: c.Path, Reason: reason, RealPath: rp, Detail: detail}
	}
	data, err := s.d.CollectFS.ReadFile(c.RealPath, collect.DefaultLimits.MaxFileBytes)
	switch {
	case errors.Is(err, collect.ErrNotText):
		return protocol.CollectedFile{}, skip(collect.ReasonNotText, ""), nil
	case errors.Is(err, collect.ErrTooLarge):
		return protocol.CollectedFile{}, skip(collect.ReasonTooLarge, ""), nil
	case err != nil:
		return protocol.CollectedFile{}, skip(collect.ReasonUnreadable, err.Error()), nil
	}
	if len(data) == 0 {
		// The server takes at least one byte; an empty file is filed as one.
		return protocol.CollectedFile{}, skip(collect.ReasonUnreadable, "empty file"), nil
	}
	sum := sha256.Sum256(data)
	checksum := hex.EncodeToString(sum[:])
	name := truncate(path.Base(c.Path), protocol.MaxFileName)
	ref := &protocol.FileCollection{ProfileID: p.ID, Path: c.Path, RealPath: c.RealPath}

	var prep *protocol.FilePrepareResponse
	err = s.withAuth(func(secret string) error {
		var e error
		prep, e = s.client.FilesPrepare(ctx, secret, protocol.FilePrepareRequest{
			Name: name, MimeType: protocol.FileMimeText, SizeBytes: len(data), Checksum: checksum, Collection: ref,
		})
		return e
	})
	if err != nil {
		return protocol.CollectedFile{}, uploadSkip(c, rp, err), err
	}
	if prep.Unchanged {
		return protocol.CollectedFile{Path: c.Path, Outcome: "unchanged", EvidenceID: prep.EvidenceID}, nil, nil
	}
	if err := s.client.Upload(ctx, prep.UploadURL, s.creds.AllowInsecureLocalhost, data, protocol.FileMimeText); err != nil {
		return protocol.CollectedFile{}, skip(collect.ReasonUploadFailed, err.Error()), err
	}
	var done *protocol.FileCompleteResponse
	err = s.withAuth(func(secret string) error {
		var e error
		done, e = s.client.FilesComplete(ctx, secret, protocol.FileCompleteRequest{
			ArtifactID: prep.ArtifactID, Name: name, MimeType: protocol.FileMimeText, Checksum: checksum, Collection: ref,
		})
		return e
	})
	if err != nil {
		return protocol.CollectedFile{}, uploadSkip(c, rp, err), err
	}
	outcome := done.Outcome
	if outcome == "" {
		outcome = protocol.CollectionOutcomeNew
	}
	return protocol.CollectedFile{Path: c.Path, Outcome: outcome, EvidenceID: done.EvidenceID}, nil, nil
}

// uploadSkip: the server refused the path (its own check against the profile)
// or the upload failed.
func uploadSkip(c collect.Candidate, rp string, err error) *collect.Skip {
	var e *protocol.APIError
	if protocol.IsCollectionPathRefused(err) && errors.As(err, &e) && slices.Contains(collect.SkipReasons, e.Reason) {
		return &collect.Skip{Path: c.Path, Reason: e.Reason, RealPath: rp, Detail: "refused by the server"}
	}
	return &collect.Skip{Path: c.Path, Reason: collect.ReasonUploadFailed, RealPath: rp, Detail: err.Error()}
}

// collectionStates is the status view, sorted.
func (s *Sensor) collectionStates() []CollectionState {
	out := make([]CollectionState, 0, len(s.collections))
	for _, c := range s.collections {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProfileID < out[j].ProfileID })
	return out
}
