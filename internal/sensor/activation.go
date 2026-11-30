package sensor

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/enrollsrc"
	"github.com/episki/sensor/internal/hostfacts"
	"github.com/episki/sensor/internal/protocol"
	"github.com/episki/sensor/internal/version"
)

// Browser approval ("activation"): the sensor asks the server for a short
// code, a person signs in to episki in a browser and approves this device,
// and the sensor, polling, receives its identity. The device is owned by the
// person who approved it. See docs/protocol.md, "Browser approval".

// Outcomes of one poll, besides success.
var (
	ErrActivationPending  = errors.New("waiting for the device to be approved in episki")
	ErrActivationSlowDown = errors.New("polling too fast")
	ErrActivationDenied   = errors.New("the device was denied in episki")
	ErrActivationExpired  = errors.New("the approval code expired before the device was approved")
)

// ActivateOptions start a browser approval.
type ActivateOptions struct {
	Server                 string
	AllowInsecureLocalhost bool
	Force                  bool // even when already enrolled
}

// StartActivation asks the server for a browser approval for this host. It
// refuses when the sensor is already enrolled (unless Force).
func StartActivation(ctx context.Context, o ActivateOptions, d Deps) (*enrollsrc.Pending, error) {
	d.fill()
	origin, err := protocol.ValidateServer(o.Server, o.AllowInsecureLocalhost)
	if err != nil {
		return nil, err
	}
	if existing, err := d.Store.Load(); err == nil && existing != nil && !o.Force {
		return nil, ErrAlreadyEnrolled
	} else if err != nil && !errors.Is(err, creds.ErrNotEnrolled) && !o.Force {
		return nil, fmt.Errorf("reading existing credentials: %w", err)
	}
	host, _ := gatherHost(ctx, d)
	preview := protocol.DeviceHost{
		Hostname:      host.Hostname,
		OSFamily:      ptrOr(host.OSFamily, hostfacts.OSFamily(runtime.GOOS)),
		OSName:        host.OSName,
		OSVersion:     host.OSVersion,
		HardwareModel: host.HardwareModel,
	}
	if preview.OSFamily == "" {
		preview.OSFamily = protocol.OSOther
	}
	resp, err := d.NewClient(origin).DeviceStart(ctx, protocol.DeviceStartRequest{Host: preview})
	if err != nil {
		if protocol.IsNotFound(err) {
			return nil, errors.New("this episki does not offer browser approval (use a deployment key instead)")
		}
		return nil, err
	}
	return &enrollsrc.Pending{
		Server:                  origin,
		AllowInsecureLocalhost:  o.AllowInsecureLocalhost,
		DeviceCode:              resp.DeviceCode,
		UserCode:                resp.UserCode,
		VerificationURI:         resp.VerificationURI,
		VerificationURIComplete: resp.VerificationURIComplete,
		ExpiresAt:               d.Now().Add(time.Duration(resp.ExpiresIn) * time.Second).UTC(),
		Interval:                resp.Interval,
	}, nil
}

// GatherHost collects this host's facts for enrollment (identity queries,
// else native facts), for a caller that polls a browser approval itself.
func GatherHost(ctx context.Context, d Deps) (protocol.HostFacts, *string) {
	d.fill()
	return gatherHost(ctx, d)
}

// PollActivation polls once. It returns the stored credentials once the
// device is approved, else one of the ErrActivation* errors or a transport
// error. host is what to enroll as (gatherHost's result).
func PollActivation(ctx context.Context, p *enrollsrc.Pending, host protocol.HostFacts, osqv *string, d Deps) (*creds.Credentials, error) {
	d.fill()
	if !d.Now().Before(p.ExpiresAt) {
		return nil, ErrActivationExpired
	}
	origin, err := protocol.ValidateServer(p.Server, p.AllowInsecureLocalhost)
	if err != nil {
		return nil, err
	}
	resp, err := d.NewClient(origin).DeviceToken(ctx, protocol.DeviceTokenRequest{
		DeviceCode: p.DeviceCode, Host: host, SensorVersion: strPtr(version.Version), OsqueryVersion: osqv,
	})
	if err != nil {
		var ae *protocol.APIError
		if errors.As(err, &ae) && ae.Status == 400 {
			switch ae.Code {
			case protocol.CodeAuthorizationPending:
				return nil, ErrActivationPending
			case protocol.CodeSlowDown:
				return nil, ErrActivationSlowDown
			case protocol.CodeAccessDenied:
				return nil, ErrActivationDenied
			case protocol.CodeExpiredToken:
				return nil, ErrActivationExpired
			}
		}
		if protocol.IsNotFound(err) {
			return nil, errors.New("the server has no sensor API for the approving workspace (feature not enabled)")
		}
		return nil, err
	}
	c, err := storeEnrollment(d, origin, p.AllowInsecureLocalhost, resp, host.HardwareUUID)
	if err == nil {
		d.Log.Info("approved in the browser and enrolled", "sensor_id", c.SensorID, "server", origin)
	}
	return c, err
}

func ptrOr(p *string, def string) string {
	if p != nil && *p != "" {
		return *p
	}
	return def
}

// pollPendingActivation is the service's side of `activate --begin`: with no
// credentials and no deployment key, it polls a pending browser approval at
// the interval the server asked for. handled is false when there is none.
func (s *Sensor) pollPendingActivation(ctx context.Context) (wait time.Duration, handled bool) {
	e := s.d.SelfEnroll
	if e == nil || e.LoadPending == nil {
		return 0, false
	}
	p, err := e.LoadPending()
	if err != nil {
		s.recordError(err)
		return Jitter(notEnrolledWait, 0.2, s.d.Rand), true
	}
	if p == nil {
		s.resetActivation("")
		return 0, false
	}
	if p.DeviceCode != s.activationCode {
		// A new approval (`activate --begin` replaced the old one): none of
		// the old one's deadline, slow-down or host facts carry over, or a
		// short-lived code could expire waiting out its predecessor's
		// interval.
		s.resetActivation(p.DeviceCode)
	}
	now := s.d.Now()
	if now.Before(s.nextActivationPoll) {
		return s.nextActivationPoll.Sub(now), true
	}
	if s.activationHost == nil {
		host, osqv := gatherHost(ctx, s.d)
		s.activationHost, s.activationOsquery = &host, osqv
	}
	c, err := PollActivation(ctx, p, *s.activationHost, s.activationOsquery, s.d)
	interval := time.Duration(max(p.Interval, 1)) * time.Second
	switch {
	case errors.Is(err, ErrActivationPending):
		s.nextActivationPoll = now.Add(interval + s.activationSlowdown)
		return interval + s.activationSlowdown, true
	case errors.Is(err, ErrActivationSlowDown):
		s.activationSlowdown += 5 * time.Second
		s.nextActivationPoll = now.Add(interval + s.activationSlowdown)
		return interval + s.activationSlowdown, true
	case errors.Is(err, ErrActivationDenied), errors.Is(err, ErrActivationExpired):
		s.endActivation(e, p.DeviceCode)
		s.recordError(fmt.Errorf("browser approval of code %s: %w; run `episki-sensor activate` to try again", p.UserCode, err))
		return Jitter(notEnrolledWait, 0.2, s.d.Rand), true
	case errors.Is(err, ErrCredentialsNotSaved) && c != nil:
		s.endActivation(e, p.DeviceCode)
		return s.runFromMemory(c, err), true
	case err != nil:
		// Never sooner than the interval the server asked for, whatever the
		// backoff says.
		s.recordError(fmt.Errorf("polling the browser approval: %w", err))
		wait := max(s.backoff.Next(), interval+s.activationSlowdown)
		s.nextActivationPoll = now.Add(wait)
		return wait, true
	}
	s.endActivation(e, p.DeviceCode)
	s.backoff.Reset()
	s.state.LastError = ""
	return Jitter(5*time.Second, 0.5, s.d.Rand), true
}

// endActivation forgets the finished browser approval with deviceCode (and
// leaves a newer one alone).
func (s *Sensor) endActivation(e *SelfEnrollment, deviceCode string) {
	if e.RemovePending != nil {
		if err := e.RemovePending(deviceCode); err != nil {
			s.d.Log.Warn("could not remove the finished browser approval", "err", err)
		}
	}
	s.resetActivation("")
}

// resetActivation clears the per-approval polling state and binds it to
// deviceCode ("" for none).
func (s *Sensor) resetActivation(deviceCode string) {
	s.activationCode = deviceCode
	s.activationHost, s.activationOsquery = nil, nil
	s.nextActivationPoll, s.activationSlowdown = time.Time{}, 0
}
