package sensor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/enrollsrc"
	"github.com/episki/sensor/internal/protocol"
)

// SelfEnrollment is how a sensor that holds no credentials enrolls itself:
// a host sensor with the deployment key an MDM or installer put on the device
// (package enrollsrc), a cluster sensor with the token the Helm chart mounts.
//
// It enrolls only when the store holds no credentials at all. A sensor whose
// credentials the server rejects (revoked in episki) waits for an operator,
// rather than undoing the revocation with the key.
type SelfEnrollment struct {
	// Resolve reads the key, and where to use it, on every attempt, so a key
	// pushed or replaced later is picked up without a restart. It returns
	// ErrNoEnrollmentKey (possibly wrapped) when nothing is configured.
	Resolve func() (EnrollTarget, error)
	// LoadPending and RemovePending reach a browser approval started by
	// `episki-sensor activate --begin`, polled when there is no key (nil:
	// none). LoadPending returns nil, nil when there is none. RemovePending
	// removes the approval only while it is still the one with deviceCode, so
	// finishing an old approval never deletes a newer `--begin`'s.
	LoadPending   func() (*enrollsrc.Pending, error)
	RemovePending func(deviceCode string) error
}

// EnrollTarget is one enrollment credential and the origin to use it with.
type EnrollTarget struct {
	Server                 string
	AllowInsecureLocalhost bool
	Token                  string
	// Source says where Token came from, for logs; never the token.
	Source string
}

// ErrNoEnrollmentKey: no deployment key or enrollment token is configured.
var ErrNoEnrollmentKey = errors.New("no deployment key or enrollment token is configured")

// selfEnroll enrolls a sensor that holds no credentials. identity returns the
// host facts to enroll as (a cluster's identity); nil means this host's, which
// Enroll collects itself. Re-enrollment keys on host.hardware_uuid, so a
// sensor that lost its credentials (a reinstall, a deleted state volume)
// lands on the same asset, and the server retires the sensor it replaces.
func (s *Sensor) selfEnroll(ctx context.Context, identity func(context.Context) (protocol.HostFacts, error)) time.Duration {
	e := s.d.SelfEnroll
	if e == nil || e.Resolve == nil {
		s.d.Log.Warn("not enrolled; waiting for credentials", "store", s.d.Store.Location())
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	now := s.d.Now()
	// Sources are re-read every cycle (about a minute), even while a refused
	// key waits out its hour, so a key removed in favour of a browser
	// approval, or a pending approval, is noticed at once. The hour limits
	// only requests made with a key.
	t, err := e.Resolve()
	if errors.Is(err, ErrNoEnrollmentKey) {
		if wait, handled := s.pollPendingActivation(ctx); handled {
			// The sources are re-read once a cycle, so a long approval
			// interval must not hold back a deployment key delivered
			// meanwhile. nextActivationPoll keeps the approval itself from
			// being polled early.
			return min(wait, notEnrolledWait)
		}
		s.d.Log.Warn("not enrolled; waiting for credentials, a deployment key or a browser approval", "store", s.d.Store.Location())
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	if err != nil {
		s.recordError(fmt.Errorf("not enrolled, and the enrollment key cannot be used: %w", err))
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	if now.Before(s.nextEnrollTry) {
		return Jitter(min(s.nextEnrollTry.Sub(now), notEnrolledWait), 0.1, s.d.Rand)
	}
	opts := EnrollOptions{Server: t.Server, Token: t.Token, AllowInsecureLocalhost: t.AllowInsecureLocalhost}
	if identity != nil {
		host, err := identity(ctx)
		if err != nil {
			s.recordError(fmt.Errorf("enrolling: %w", err))
			return s.backoff.Next()
		}
		opts.Host = &host
	}
	c, err := Enroll(ctx, opts, s.d)
	if errors.Is(err, ErrCredentialsNotSaved) && c != nil {
		return s.runFromMemory(c, err)
	}
	if err != nil {
		s.recordError(fmt.Errorf("enrolling with the key from %s: %w", t.Source, err))
		if errors.Is(err, ErrTokenRefused) {
			// Unknown, expired, revoked or used up: no request with a key for
			// an hour (a replaced key is used then), but keep reading the
			// sources every minute for a browser approval.
			s.nextEnrollTry = now.Add(rejectedWait)
			return Jitter(notEnrolledWait, 0.2, s.d.Rand)
		}
		return s.backoff.Next()
	}
	s.backoff.Reset()
	s.state.LastError = ""
	s.d.Log.Info("enrolled", "sensor_id", c.SensorID, "server", c.Server, "key_source", t.Source)
	return Jitter(5*time.Second, 0.5, s.d.Rand)
}

// runFromMemory keeps credentials the server issued but the store could not
// save. The server enrolled this sensor (spending a key use and retiring the
// sensor before it); enrolling again would spend another and retire this
// one, every cycle. So the sensor runs on the copy in memory for the life of
// the process and retries the save each cycle (Cycle's persist), with the
// failure in status.
func (s *Sensor) runFromMemory(c *creds.Credentials, saveErr error) time.Duration {
	origin, err := protocol.ValidateServer(c.Server, c.AllowInsecureLocalhost)
	if err != nil {
		s.recordError(fmt.Errorf("enrolling: %w", err))
		return s.backoff.Next()
	}
	s.creds, s.client = c, s.d.NewClient(origin)
	s.unsaved, s.unpersisted = true, true
	s.state.Server, s.state.SensorID, s.state.CredentialsUnsaved = origin, c.SensorID, true
	s.recordError(fmt.Errorf("enrolled, but the credentials could not be saved; running on the copy in memory and retrying the save every cycle (a restart before it succeeds needs a new enrollment): %w", saveErr))
	return Jitter(5*time.Second, 0.5, s.d.Rand)
}
