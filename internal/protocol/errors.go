package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/episki/sensor/internal/redact"
)

// Stable error codes the server puts in the error body's data.code.
const (
	CodePayloadTooLarge       = "sensor_payload_too_large"
	CodeResultsNotImplemented = "sensor_results_not_implemented"
	CodeRotateRequiresCurrent = "sensor_rotate_requires_current_secret"
	// CodeCollectionProfileNotFound: the profile named in a collection was
	// removed or no longer applies to this device.
	CodeCollectionProfileNotFound = "collection_profile_not_found"
	// CodeCollectionPathRefused: the server's own check of the path against
	// the profile refused it (data.reason says why).
	CodeCollectionPathRefused = "collection_path_refused"
	// CodeSensorNotCluster: POST /cluster from a sensor whose asset is not a
	// k8s_cluster.
	CodeSensorNotCluster = "sensor_not_cluster"
	// CodeUnsupportedEncoding: the server does not take this
	// Content-Encoding (415).
	CodeUnsupportedEncoding = "sensor_unsupported_encoding"

	// Browser approval (POST /device/token, 400), as in RFC 8628.
	CodeAuthorizationPending = "authorization_pending" // not approved yet
	CodeSlowDown             = "slow_down"             // polled faster than the interval
	CodeAccessDenied         = "access_denied"         // the person denied it
	CodeExpiredToken         = "expired_token"         // expired, consumed or unknown
)

// APIError is a non-2xx answer from the server.
type APIError struct {
	Status  int
	Message string // statusMessage
	Code    string // data.code, when present
	Field   string // data.field on a 400
	Reason  string // data.reason on a 422 collection_path_refused
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("server answered %d", e.Status)
	if e.Message != "" {
		s += " " + e.Message
	}
	if e.Code != "" {
		s += " (" + e.Code + ")"
	}
	if e.Field != "" {
		s += " field=" + e.Field
	}
	if e.Reason != "" {
		s += " reason=" + e.Reason
	}
	return redact.String(s)
}

// errorBody is Nitro's error JSON: { statusCode, statusMessage, message, data }.
type errorBody struct {
	StatusMessage string `json:"statusMessage"`
	Message       string `json:"message"`
	Data          struct {
		Code   string `json:"code"`
		Field  string `json:"field"`
		Reason string `json:"reason"`
	} `json:"data"`
}

func parseAPIError(status int, body []byte) *APIError {
	e := &APIError{Status: status, Message: http.StatusText(status)}
	var b errorBody
	if json.Unmarshal(body, &b) == nil {
		if b.StatusMessage != "" {
			e.Message = b.StatusMessage
		} else if b.Message != "" {
			e.Message = b.Message
		}
		e.Code, e.Field, e.Reason = b.Data.Code, b.Data.Field, b.Data.Reason
		if len(e.Reason) > 64 {
			e.Reason = e.Reason[:64]
		}
	}
	// Never echo more than a short line of whatever the server sent.
	if len(e.Message) > 200 {
		e.Message = e.Message[:200]
	}
	return e
}

func asAPIError(err error) (*APIError, bool) {
	var e *APIError
	ok := errors.As(err, &e)
	return e, ok
}

// IsUnauthorized: the presented credential was rejected (revoked, unknown,
// expired grace). Every such failure is the same detail-free 401.
func IsUnauthorized(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Status == http.StatusUnauthorized
}

// IsPayloadTooLarge: the check-in body was over the server's cap.
func IsPayloadTooLarge(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Status == http.StatusRequestEntityTooLarge
}

// IsNotFound: the route is absent, or the sensor API is not enabled for this
// sensor's workspace (the server answers 404 for a disabled feature flag).
func IsNotFound(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Status == http.StatusNotFound
}

// IsResultsNotImplemented: the server predates posture results (EAOS-317)
// and answers POST /results with 501.
func IsResultsNotImplemented(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Status == http.StatusNotImplemented
}

// IsRotateRequiresCurrent: rotate was authenticated by the previous secret and
// did not name the secret that is now current (or a concurrent rotation won).
func IsRotateRequiresCurrent(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Status == http.StatusConflict
}

// IsRetryable: worth retrying later with backoff (network trouble, 408,
// 429, 5xx). 4xx other than those are not fixed by retrying.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	e, ok := asAPIError(err)
	if !ok {
		return true // transport error
	}
	return e.Status == http.StatusRequestTimeout || e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// IsNotCluster: POST /cluster was refused because this sensor's asset is not
// a Kubernetes cluster.
func IsNotCluster(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Status == http.StatusConflict && e.Code == CodeSensorNotCluster
}

// encodingRefused reports whether the answer to a gzip body says the server
// cannot read gzip: a 415 from a core that knows encodings, or a 400 that
// names no field and no code, which is how a core from before gzip support
// answers a body it cannot parse as JSON. A 400 with a field is a schema
// error on a body the server did decode, and is not retried.
func encodingRefused(err error) bool {
	e, ok := asAPIError(err)
	if !ok {
		return false
	}
	return e.Status == http.StatusUnsupportedMediaType ||
		(e.Status == http.StatusBadRequest && e.Field == "" && e.Code == "")
}

// IsCollectionProfileNotFound: the profile a collection names is gone.
func IsCollectionProfileNotFound(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Status == http.StatusNotFound && e.Code == CodeCollectionProfileNotFound
}

// IsCollectionPathRefused: the server refused the path for the profile.
func IsCollectionPathRefused(err error) bool {
	e, ok := asAPIError(err)
	return ok && e.Code == CodeCollectionPathRefused
}
