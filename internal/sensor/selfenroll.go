package sensor

import (
	"context"
	"errors"
	"fmt"
	"time"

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
	if now.Before(s.nextEnrollTry) {
		return Jitter(min(s.nextEnrollTry.Sub(now), rejectedWait), 0.1, s.d.Rand)
	}
	t, err := e.Resolve()
	if errors.Is(err, ErrNoEnrollmentKey) {
		s.d.Log.Warn("not enrolled; waiting for credentials or a deployment key", "store", s.d.Store.Location())
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	if err != nil {
		s.recordError(fmt.Errorf("not enrolled, and the enrollment key cannot be used: %w", err))
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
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
		// The server enrolled this sensor (spending a key use and retiring
		// the sensor before it). Enrolling again would spend another and
		// retire this one, every cycle, so keep the issued credentials in
		// memory for the life of the process and retry the save each cycle
		// (Cycle's persist), with the failure in status.
		origin, verr := protocol.ValidateServer(c.Server, c.AllowInsecureLocalhost)
		if verr != nil {
			s.recordError(fmt.Errorf("enrolling: %w", verr))
			return s.backoff.Next()
		}
		s.creds, s.client = c, s.d.NewClient(origin)
		s.unsaved, s.unpersisted = true, true
		s.state.Server, s.state.SensorID, s.state.CredentialsUnsaved = origin, c.SensorID, true
		s.recordError(fmt.Errorf("enrolled, but the credentials could not be saved; running on the copy in memory and retrying the save every cycle (a restart before it succeeds needs a new enrollment): %w", err))
		return Jitter(5*time.Second, 0.5, s.d.Rand)
	}
	if err != nil {
		s.recordError(fmt.Errorf("enrolling with the key from %s: %w", t.Source, err))
		if errors.Is(err, ErrTokenRefused) {
			// Unknown, expired, revoked or used up: a replaced key is picked
			// up on the next attempt.
			s.nextEnrollTry = now.Add(rejectedWait)
			return Jitter(rejectedWait, 0.2, s.d.Rand)
		}
		return s.backoff.Next()
	}
	s.backoff.Reset()
	s.state.LastError = ""
	s.d.Log.Info("enrolled", "sensor_id", c.SensorID, "server", c.Server, "key_source", t.Source)
	return Jitter(5*time.Second, 0.5, s.d.Rand)
}
