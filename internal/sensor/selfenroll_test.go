package sensor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/fakecore"
)

// newUnenrolledHost is a host sensor with no credentials whose deployment key
// comes from key (nil: none configured).
func newUnenrolledHost(t *testing.T, key func() (string, error)) (*harness, *Sensor) {
	t.Helper()
	h := newHarness(t)
	_ = h.store.Delete()
	h.deps.Store = h.store
	h.deps.SelfEnroll = &SelfEnrollment{Resolve: func() (EnrollTarget, error) {
		if key == nil {
			return EnrollTarget{}, ErrNoEnrollmentKey
		}
		k, err := key()
		if err != nil {
			return EnrollTarget{}, err
		}
		return EnrollTarget{Server: h.core.URL(), AllowInsecureLocalhost: true, Token: k, Source: "test"}, nil
	}}
	return h, New(h.deps)
}

func TestHostSelfEnrollsWithADeploymentKey(t *testing.T) {
	key := fakecore.NewDeploymentKey()
	h, s := newUnenrolledHost(t, func() (string, error) { return key, nil })
	h.core.AddToken(key, fakecore.Unlimited)
	ctx := context.Background()
	if wait := s.Cycle(ctx); wait > 10*time.Second {
		t.Fatalf("enrolling cycle waited %v (%s)", wait, s.state.LastError)
	}
	c, err := h.store.Load()
	if err != nil {
		t.Fatalf("not enrolled: %v", err)
	}
	if enr := h.core.Enrolled(); len(enr) != 2 || enr[1]["token"] != key {
		t.Fatalf("enrollments = %d", len(enr))
	}
	// The next cycle checks in as the new sensor.
	h.now = h.now.Add(time.Minute)
	s.Cycle(ctx)
	if len(h.core.Snapshot()) == 0 || s.state.SensorID != c.SensorID {
		t.Fatalf("did not check in after enrolling: %+v", s.state)
	}
	// An unlimited key is never used up.
	if n, ok := h.core.Uses(key); !ok || n != fakecore.Unlimited {
		t.Fatalf("uses = %d %v", n, ok)
	}
}

func TestHostWithoutAKeyWaitsQuietly(t *testing.T) {
	_, s := newUnenrolledHost(t, nil)
	if w := s.Cycle(context.Background()); w != notEnrolledWait {
		t.Fatalf("wait = %v", w)
	}
	if s.state.LastError != "" {
		t.Fatalf("no key configured is not an error: %q", s.state.LastError)
	}
}

func TestHostWithAnUnusableKeyRecordsWhy(t *testing.T) {
	_, s := newUnenrolledHost(t, func() (string, error) { return "", errors.New("enrollment file: mode 644 lets others read it") })
	s.Cycle(context.Background())
	if !strings.Contains(s.state.LastError, "lets others read it") {
		t.Fatalf("last error = %q", s.state.LastError)
	}
}

func TestHostDoesNotReenrollWhenRevoked(t *testing.T) {
	key := fakecore.NewDeploymentKey()
	h, s := newUnenrolledHost(t, func() (string, error) { return key, nil })
	h.core.AddToken(key, fakecore.Unlimited)
	ctx := context.Background()
	s.Cycle(ctx)
	c, err := h.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	h.core.Revoke(c.SensorID)
	h.now = h.now.Add(time.Hour)
	if wait := s.Cycle(ctx); wait < 45*time.Minute {
		t.Fatalf("wait = %v, want ~1h after a rejection", wait)
	}
	if len(h.core.Enrolled()) != 2 {
		t.Fatal("a revoked sensor re-enrolled itself with the deployment key, undoing the revocation")
	}
}

func TestHostWithARefusedKeyRetriesHourly(t *testing.T) {
	key := fakecore.NewDeploymentKey() // unknown to the server until added
	h, s := newUnenrolledHost(t, func() (string, error) { return key, nil })
	ctx := context.Background()
	// Short recheck (a browser approval may replace the key), but no request
	// with a key for an hour: the key is valid by minute 10 and still unused.
	if wait := s.Cycle(ctx); wait > 2*time.Minute {
		t.Fatalf("wait = %v, want a short recheck after a refused key", wait)
	}
	if _, err := h.store.Load(); !errors.Is(err, creds.ErrNotEnrolled) {
		t.Fatalf("enrolled with a refused key: %v", err)
	}
	h.core.AddToken(key, 1)
	h.now = h.now.Add(10 * time.Minute)
	s.Cycle(ctx)
	if _, err := h.store.Load(); !errors.Is(err, creds.ErrNotEnrolled) {
		t.Fatal("asked again with the key before the hour was over")
	}
	h.now = h.now.Add(51 * time.Minute)
	s.Cycle(ctx)
	if _, err := h.store.Load(); err != nil {
		t.Fatalf("did not enroll once the key was accepted: %v (%s)", err, s.state.LastError)
	}
}

// An error that quotes a key is redacted before it reaches status/state.json.
func TestRecordedErrorsAreRedacted(t *testing.T) {
	key := "epd_" + strings.Repeat("Q", 43)
	_, s := newUnenrolledHost(t, func() (string, error) { return "", errors.New(`enrollment file: unknown field "` + key + `"`) })
	s.Cycle(context.Background())
	if strings.Contains(s.state.LastError, key[4:]) || !strings.Contains(s.state.LastError, "epd_[REDACTED]") {
		t.Fatalf("last error = %q", s.state.LastError)
	}
}
