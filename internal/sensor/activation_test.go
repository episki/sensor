package sensor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/episki/sensor/internal/enrollsrc"
	"github.com/episki/sensor/internal/fakecore"
)

// newPendingHost is an unenrolled host sensor whose service polls the pending
// browser approval held in *pending (no deployment key unless key is set).
func newPendingHost(t *testing.T) (*harness, *Sensor, **enrollsrc.Pending, *string) {
	t.Helper()
	h := newHarness(t)
	_ = h.store.Delete()
	var pending *enrollsrc.Pending
	var key string
	h.deps.SelfEnroll = &SelfEnrollment{
		Resolve: func() (EnrollTarget, error) {
			if key == "" {
				return EnrollTarget{}, ErrNoEnrollmentKey
			}
			return EnrollTarget{Server: h.core.URL(), AllowInsecureLocalhost: true, Token: key, Source: "test"}, nil
		},
		LoadPending: func() (*enrollsrc.Pending, error) { return pending, nil },
		RemovePending: func(code string) error {
			if pending != nil && pending.DeviceCode == code {
				pending = nil
			}
			return nil
		},
	}
	return h, New(h.deps), &pending, &key
}

func start(t *testing.T, h *harness) *enrollsrc.Pending {
	t.Helper()
	p, err := StartActivation(context.Background(), ActivateOptions{Server: h.core.URL(), AllowInsecureLocalhost: true}, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStartActivationSendsOnlyAPreview(t *testing.T) {
	h, _, _, _ := newPendingHost(t)
	p := start(t, h)
	if !strings.HasPrefix(p.DeviceCode, "epc_") || p.UserCode == "" || !strings.HasPrefix(p.VerificationURIComplete, h.core.URL()+"/sensors/activate?code=") {
		t.Fatalf("pending = %+v", p)
	}
	if want := h.now.Add(900 * time.Second); !p.ExpiresAt.Equal(want) {
		t.Fatalf("expires %v, want %v", p.ExpiresAt, want)
	}
	host := h.core.DeviceStarts[0]["host"].(map[string]any)
	if host["hostname"] == "" || host["os_family"] == "" {
		t.Fatalf("preview = %+v", host)
	}
	for _, f := range []string{"hardware_uuid", "ip_addresses", "mac_addresses", "serial_number"} {
		if _, ok := host[f]; ok {
			t.Errorf("the preview carries %s", f)
		}
	}
}

func TestStartActivationRefusesWhenEnrolled(t *testing.T) {
	h := newHarness(t)
	if _, err := StartActivation(context.Background(), ActivateOptions{Server: h.core.URL(), AllowInsecureLocalhost: true}, h.deps); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("err = %v", err)
	}
}

func TestServicePollsAPendingApprovalUntilApproved(t *testing.T) {
	h, s, pending, _ := newPendingHost(t)
	*pending = start(t, h)
	ctx := context.Background()

	if wait := s.Cycle(ctx); wait != 5*time.Second {
		t.Fatalf("pending: wait = %v, want the server's interval", wait)
	}
	if s.state.LastError != "" {
		t.Fatalf("waiting for a person is not an error: %q", s.state.LastError)
	}
	// Within the interval it does not poll again.
	polls := h.core.DevicePolls
	h.now = h.now.Add(2 * time.Second)
	s.Cycle(ctx)
	if h.core.DevicePolls != polls {
		t.Fatal("polled before the interval was over")
	}
	// slow_down adds 5 s to every later wait.
	h.core.SlowDownNext = true
	h.now = h.now.Add(4 * time.Second)
	if wait := s.Cycle(ctx); wait != 10*time.Second {
		t.Fatalf("slow_down: wait = %v", wait)
	}

	if !h.core.SetDevice((*pending).UserCode, "approved") {
		t.Fatal("unknown user code")
	}
	h.now = h.now.Add(11 * time.Second)
	s.Cycle(ctx)
	c, err := h.store.Load()
	if err != nil {
		t.Fatalf("not enrolled after approval: %v (%s)", err, s.state.LastError)
	}
	if *pending != nil {
		t.Fatal("the finished approval was not removed")
	}
	enr := h.core.Enrolled()
	if len(enr) != 2 || enr[1]["device_code"] == nil || enr[1]["host"].(map[string]any)["hardware_uuid"] == "" {
		t.Fatalf("enrollments = %+v", enr)
	}
	h.now = h.now.Add(time.Minute)
	s.Cycle(ctx)
	if s.state.SensorID != c.SensorID || len(h.core.Snapshot()) == 0 {
		t.Fatal("did not check in after approval")
	}
}

func TestServiceForgetsADeniedOrExpiredApproval(t *testing.T) {
	for _, status := range []string{"denied", "expired"} {
		t.Run(status, func(t *testing.T) {
			h, s, pending, _ := newPendingHost(t)
			*pending = start(t, h)
			h.core.SetDevice((*pending).UserCode, status)
			s.Cycle(context.Background())
			if *pending != nil {
				t.Fatal("kept polling a dead approval")
			}
			if !strings.Contains(s.state.LastError, "episki-sensor activate") {
				t.Fatalf("last error = %q", s.state.LastError)
			}
		})
	}
}

func TestServiceStopsPollingAtExpiryWithoutAskingTheServer(t *testing.T) {
	h, s, pending, _ := newPendingHost(t)
	*pending = start(t, h)
	h.now = h.now.Add(16 * time.Minute)
	polls := h.core.DevicePolls
	s.Cycle(context.Background())
	if *pending != nil || h.core.DevicePolls != polls {
		t.Fatalf("pending=%v polls=%d", *pending, h.core.DevicePolls-polls)
	}
}

func TestADeploymentKeyWinsOverAPendingApproval(t *testing.T) {
	h, s, pending, key := newPendingHost(t)
	*pending = start(t, h)
	*key = fakecore.NewDeploymentKey()
	h.core.AddToken(*key, fakecore.Unlimited)
	s.Cycle(context.Background())
	if _, err := h.store.Load(); err != nil {
		t.Fatalf("not enrolled with the key: %v", err)
	}
	if h.core.DevicePolls != 0 {
		t.Fatal("polled the approval although a key was configured")
	}
}

// A refused key's hour does not hold up a browser approval started after it.
func TestARefusedKeyDoesNotDelayABrowserApproval(t *testing.T) {
	h, s, pending, key := newPendingHost(t)
	*key = fakecore.NewDeploymentKey() // unknown: refused
	ctx := context.Background()
	s.Cycle(ctx)
	*key = "" // the administrator removes it and runs activate --begin
	*pending = start(t, h)
	h.core.SetDevice((*pending).UserCode, "approved")
	h.now = h.now.Add(2 * time.Minute)
	s.Cycle(ctx)
	if _, err := h.store.Load(); err != nil {
		t.Fatalf("the approval waited behind the refused key: %v (%s)", err, s.state.LastError)
	}
}

// Finishing an old approval leaves a newer --begin's pending file alone.
func TestFinishingAnOldApprovalKeepsANewerOne(t *testing.T) {
	h, s, pending, _ := newPendingHost(t)
	old := start(t, h)
	*pending = old
	h.core.SetDevice(old.UserCode, "denied")
	newer := start(t, h)
	// The service loaded the old one; a new --begin replaces it before cleanup.
	s.d.SelfEnroll.LoadPending = func() (*enrollsrc.Pending, error) { p := old; *pending = newer; return p, nil }
	s.Cycle(context.Background())
	if *pending != newer {
		t.Fatal("cleanup of the denied approval deleted the newer one")
	}
}

// After a transport error the next poll still waits at least the interval.
func TestAPollErrorStillWaitsTheInterval(t *testing.T) {
	h, s, pending, _ := newPendingHost(t)
	p := start(t, h)
	p.Interval = 60
	*pending = p
	h.core.Close() // the server goes away
	if wait := s.Cycle(context.Background()); wait < 60*time.Second {
		t.Fatalf("wait = %v, want at least the 60 s interval", wait)
	}
}

// The server's interval is honoured as given, and refused only when it leaves
// no time to poll before the code expires.
func TestTheServersIntervalIsHonoured(t *testing.T) {
	h, _, _, _ := newPendingHost(t)
	h.core.SetDeviceInterval(120)
	if p := start(t, h); p.Interval != 120 {
		t.Fatalf("interval = %d, want 120", p.Interval)
	}
	h.core.SetDeviceInterval(900)
	if _, err := StartActivation(context.Background(), ActivateOptions{Server: h.core.URL(), AllowInsecureLocalhost: true}, h.deps); err == nil {
		t.Fatal("an interval as long as the code's lifetime was accepted")
	}
}

// A replacement `activate --begin` starts with its own timing: the old
// approval's deadline and slow-down do not carry over, so a short-lived code
// is polled at once rather than after its predecessor's interval.
func TestAReplacedApprovalStartsItsOwnTiming(t *testing.T) {
	h, s, pending, _ := newPendingHost(t)
	ctx := context.Background()
	h.core.DeviceInterval = 600
	*pending = start(t, h)
	h.core.SlowDownNext = true
	s.Cycle(ctx) // slow_down: the next poll is 605 s away
	if s.activationSlowdown == 0 {
		t.Fatal("slow_down was not recorded")
	}

	h.core.DeviceInterval = 5
	*pending = start(t, h) // replaced
	polls := h.core.DevicePolls
	h.now = h.now.Add(time.Second)
	s.Cycle(ctx)
	if h.core.DevicePolls != polls+1 {
		t.Fatal("the new approval waited out the old one's deadline")
	}
	if s.activationSlowdown != 0 || s.activationCode != (*pending).DeviceCode {
		t.Fatalf("slowdown = %v, code bound = %v", s.activationSlowdown, s.activationCode == (*pending).DeviceCode)
	}
	if !s.nextActivationPoll.Equal(h.now.Add(5 * time.Second)) {
		t.Fatalf("next poll at %v, want the new interval", s.nextActivationPoll.Sub(h.now))
	}
}

// The pending file going away clears the state, so a later approval that
// happens to reuse nothing still starts fresh.
func TestARemovedApprovalClearsItsTiming(t *testing.T) {
	h, s, pending, _ := newPendingHost(t)
	*pending = start(t, h)
	s.Cycle(context.Background())
	*pending = nil
	s.Cycle(context.Background())
	if s.activationCode != "" || !s.nextActivationPoll.IsZero() || s.activationHost != nil {
		t.Fatal("state of a removed approval kept")
	}
}

// A long approval interval does not hold back a deployment key: the service
// still re-reads its sources about once a minute, without polling the
// approval early.
func TestALongApprovalIntervalStillReadsKeysEveryMinute(t *testing.T) {
	h, s, pending, key := newPendingHost(t)
	ctx := context.Background()
	h.core.DeviceInterval = 600
	*pending = start(t, h)
	if wait := s.Cycle(ctx); wait > notEnrolledWait {
		t.Fatalf("wait = %v, want at most %v", wait, notEnrolledWait)
	}
	polls := h.core.DevicePolls
	h.now = h.now.Add(notEnrolledWait)
	if wait := s.Cycle(ctx); wait > notEnrolledWait {
		t.Fatalf("second wait = %v", wait)
	}
	if h.core.DevicePolls != polls {
		t.Fatal("polled the approval before its interval")
	}
	*key = fakecore.NewDeploymentKey()
	h.core.AddToken(*key, fakecore.Unlimited)
	h.now = h.now.Add(notEnrolledWait)
	s.Cycle(ctx)
	if _, err := h.store.Load(); err != nil {
		t.Fatalf("a key delivered during a long approval interval was not used: %v", err)
	}
}
