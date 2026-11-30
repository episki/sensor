package sensor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/hostfacts"
	"github.com/episki/sensor/internal/protocol"
	"github.com/episki/sensor/internal/version"
)

// EnrollOptions are the inputs to Enroll.
type EnrollOptions struct {
	Server                 string
	Token                  string
	AllowInsecureLocalhost bool
	// Force replaces existing credentials.
	Force bool
	// Host, when set, is enrolled as is instead of this machine's facts
	// (a cluster sensor enrolls the cluster).
	Host *protocol.HostFacts
}

const enrollAttempts = 4

// ErrTokenRefused means the server refused the enrollment token.
var ErrTokenRefused = errors.New("the server refused the enrollment token (unknown, expired, revoked or used up)")

// ErrCredentialsNotSaved means the server enrolled the sensor but its
// credentials could not be stored.
var ErrCredentialsNotSaved = errors.New("credentials not saved")

// ErrAlreadyEnrolled means credentials exist and Force was not set.
var ErrAlreadyEnrolled = errors.New("this host is already enrolled (use --force to replace its credentials, or uninstall-credentials first)")

// Enroll collects host facts (the identity queries, else native facts), trades
// the token for a sensor identity and stores it.
func Enroll(ctx context.Context, o EnrollOptions, d Deps) (*creds.Credentials, error) {
	d.fill()
	origin, err := protocol.ValidateServer(o.Server, o.AllowInsecureLocalhost)
	if err != nil {
		return nil, err
	}
	if !protocol.IsEnrollmentToken(o.Token) {
		return nil, errors.New("enrollment token has the wrong shape (expected epe_ or epd_ followed by 43 characters)")
	}
	if existing, err := d.Store.Load(); err == nil && existing != nil && !o.Force {
		return nil, ErrAlreadyEnrolled
	} else if err != nil && !errors.Is(err, creds.ErrNotEnrolled) && !o.Force {
		return nil, fmt.Errorf("reading existing credentials: %w", err)
	}

	if o.Host != nil {
		return enrollHost(ctx, o, d, origin, *o.Host, nil)
	}
	host, osqv := gatherHost(ctx, d)
	return enrollHost(ctx, o, d, origin, host, osqv)
}

// gatherHost collects this host's facts for enrollment: the identity queries
// when osquery is available, else native facts, with a minted hardware id
// when there is none.
func gatherHost(ctx context.Context, d Deps) (protocol.HostFacts, *string) {
	res := hostfacts.Results{}
	var osqv *string
	if d.Runner != nil && d.Runner.Available() == nil {
		if v, err := d.Runner.Version(ctx); err == nil {
			osqv = &v
			for _, q := range IdentityQueries {
				rows, err := d.Runner.Run(ctx, q.Query)
				if err != nil {
					d.Log.Warn("identity query failed; using native facts for it", "name", q.Name, "err", err)
					continue
				}
				res[q.Name] = rows
			}
		}
	}
	if osqv == nil {
		d.Log.Warn("osquery unavailable; enrolling with native host facts", "osqueryi", d.OsqueryPath)
	}
	host := hostfacts.Facts(res, d.Native(), "")
	if host.HardwareUUID == "" {
		// No hardware identity without osquery on this OS: mint one and keep it
		// in the credentials, so this host stays one asset across check-ins.
		host.HardwareUUID = "episki-sensor-" + randomHex(16)
	}
	return host, osqv
}

// enrollHost trades the token and host facts for a sensor identity and
// stores it.
func enrollHost(ctx context.Context, o EnrollOptions, d Deps, origin string, host protocol.HostFacts, osqv *string) (*creds.Credentials, error) {
	if host.HardwareUUID == "" {
		return nil, errors.New("no hardware identity to enroll with")
	}
	req := protocol.EnrollRequest{
		Token:          o.Token,
		Host:           host,
		SensorVersion:  strPtr(version.Version),
		OsqueryVersion: osqv,
	}
	client := d.NewClient(origin)
	var resp *protocol.EnrollResponse
	var err error
	// Retry what retrying can fix (network, 429 from the per-IP enroll rate
	// limit when a fleet enrolls at once, 5xx). A token failure is final.
	for attempt := 0; ; attempt++ {
		resp, err = client.Enroll(ctx, req)
		if err == nil || !protocol.IsRetryable(err) || attempt >= enrollAttempts-1 {
			break
		}
		wait := Jitter(time.Duration(2<<attempt)*time.Second, 0.5, d.Rand)
		d.Log.Warn("enrollment failed; retrying", "err", err, "in", wait)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	if err != nil {
		if protocol.IsUnauthorized(err) {
			return nil, ErrTokenRefused
		}
		if protocol.IsNotFound(err) {
			return nil, errors.New("the server has no sensor API for this token's workspace (feature not enabled, or wrong server)")
		}
		return nil, err
	}
	return storeEnrollment(d, origin, o.AllowInsecureLocalhost, resp, host.HardwareUUID)
}

// storeEnrollment saves the identity the server issued (by /enroll or an
// approved /device/token).
func storeEnrollment(d Deps, origin string, insecure bool, resp *protocol.EnrollResponse, hardwareUUID string) (*creds.Credentials, error) {
	c := &creds.Credentials{
		Server:                 origin,
		AllowInsecureLocalhost: insecure,
		SensorID:               resp.SensorID,
		AssetID:                resp.AssetID,
		Secret:                 resp.Secret,
		EnrolledAt:             d.Now().UTC(),
		HardwareUUID:           hardwareUUID,
	}
	if err := d.Store.Save(c); err != nil {
		// The server already counted the enrollment; without the secret the
		// sensor cannot authenticate, so say exactly what happened. The
		// credentials are returned with the error so a long-running caller
		// (a cluster sensor) can keep them in memory and retry the save
		// rather than enroll again.
		return c, fmt.Errorf("%w: enrolled as sensor %s but could not store its secret (%v); revoke that sensor in episki and enroll again", ErrCredentialsNotSaved, resp.SensorID, err)
	}
	d.Log.Info("enrolled", "sensor_id", resp.SensorID, "asset_id", resp.AssetID, "server", origin, "store", d.Store.Location())
	return c, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
