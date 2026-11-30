package protocol

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/episki/sensor/internal/version"
)

const apiPrefix = "/api/sensor/v1"

// maxResponseBytes caps what the sensor reads from any response.
const maxResponseBytes = 4 * 1024 * 1024

var (
	secretRE = regexp.MustCompile(`^eps_[A-Za-z0-9_-]{43}$`)
	// An enrollment credential: an enrollment token (epe_, short-lived) or a
	// deployment key (epd_, long-lived, what MDM and installers carry). Both
	// go to /enroll the same way.
	tokenRE = regexp.MustCompile(`^ep[ed]_[A-Za-z0-9_-]{43}$`)
)

var (
	deviceCodeRE = regexp.MustCompile(`^epc_[A-Za-z0-9_-]{43}$`)
	userCodeRE   = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)
)

// IsSensorSecret reports whether s has the shape of a sensor secret.
func IsSensorSecret(s string) bool { return secretRE.MatchString(s) }

// IsEnrollmentToken reports whether s has the shape of an enrollment token or
// a deployment key.
func IsEnrollmentToken(s string) bool { return tokenRE.MatchString(s) }

// ValidateServer checks that server is an origin the sensor may talk to:
// https://host[:port], or http://localhost[:port] only when allowInsecureLocalhost.
// It returns the normalised origin (no trailing slash).
func ValidateServer(server string, allowInsecureLocalhost bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil {
		return "", fmt.Errorf("invalid server URL: %w", err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", fmt.Errorf("server must be an origin like https://app.example.com (no path, query or credentials)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowInsecureLocalhost {
			return "", fmt.Errorf("server must use https (http is allowed only for localhost with --insecure-localhost)")
		}
		if !isLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("--insecure-localhost allows http only for localhost, 127.0.0.1 or ::1, not %q", u.Hostname())
		}
	default:
		return "", fmt.Errorf("server must use https")
	}
	return u.Scheme + "://" + u.Host, nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Client talks to one episki server. It is safe for concurrent use; the
// secret is passed per call so rotation never races a request.
type Client struct {
	base string
	http *http.Client
	// plainOnly is set once the server refused a gzip body, so later bodies
	// go out uncompressed without a refused attempt each time. Shared by
	// copies (WithHTTPClient); ResetCompression clears it.
	plainOnly *atomic.Bool
}

// NewClient builds a client for an origin already passed through ValidateServer.
func NewClient(origin string) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.Proxy = http.ProxyFromEnvironment
	return &Client{
		plainOnly: &atomic.Bool{},
		base:      strings.TrimRight(origin, "/"),
		http: &http.Client{
			Timeout:   60 * time.Second,
			Transport: tr,
			// Never follow redirects: the sensor talks to exactly one origin,
			// and a redirect is not something it should silently obey.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// WithHTTPClient replaces the HTTP client (tests).
func (c *Client) WithHTTPClient(h *http.Client) *Client {
	cp := *c
	cp.http = h
	return &cp
}

// Origin is the server origin this client talks to.
func (c *Client) Origin() string { return c.base }

// Enroll trades an enrollment token and host facts for a sensor identity.
func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	if !IsEnrollmentToken(req.Token) {
		return nil, errors.New("enrollment token has the wrong shape (expected epe_ or epd_ followed by 43 characters)")
	}
	var out EnrollResponse
	if err := c.do(ctx, http.MethodPost, "/enroll", "", req, &out); err != nil {
		return nil, err
	}
	if !IsSensorSecret(out.Secret) || out.SensorID == "" {
		return nil, errors.New("server returned an enrollment response without a valid sensor id and secret")
	}
	return &out, nil
}

// DeviceStart begins a browser approval: the server returns a device code to
// poll with and a user code for a person to approve at the verification URI.
// The URIs must be on this client's origin, so the sensor never sends anyone
// elsewhere.
func (c *Client) DeviceStart(ctx context.Context, req DeviceStartRequest) (*DeviceStartResponse, error) {
	var out DeviceStartResponse
	if err := c.do(ctx, http.MethodPost, "/device/start", "", req, &out); err != nil {
		return nil, err
	}
	if !deviceCodeRE.MatchString(out.DeviceCode) || !userCodeRE.MatchString(out.UserCode) {
		return nil, errors.New("server returned a browser approval without a valid device code and user code")
	}
	for _, u := range []string{out.VerificationURI, out.VerificationURIComplete} {
		if err := c.sameOrigin(u); err != nil {
			return nil, fmt.Errorf("server returned a verification URI %w", err)
		}
	}
	if out.ExpiresIn <= 0 || out.ExpiresIn > 3600 {
		return nil, fmt.Errorf("server returned a browser approval lifetime of %d s", out.ExpiresIn)
	}
	// The interval is honoured as given (polling sooner earns slow_down); one
	// that leaves no time to poll before the code expires is refused.
	if out.Interval < 1 {
		out.Interval = 5
	}
	if out.Interval >= out.ExpiresIn {
		return nil, fmt.Errorf("server returned a poll interval of %d s for a code that expires in %d s", out.Interval, out.ExpiresIn)
	}
	return &out, nil
}

// DeviceToken polls a browser approval. Until it is approved the error is an
// *APIError with data.code authorization_pending, slow_down, access_denied or
// expired_token; once approved it returns the sensor's identity, exactly as
// Enroll does.
func (c *Client) DeviceToken(ctx context.Context, req DeviceTokenRequest) (*EnrollResponse, error) {
	if !deviceCodeRE.MatchString(req.DeviceCode) {
		return nil, errors.New("device code has the wrong shape")
	}
	var out EnrollResponse
	if err := c.do(ctx, http.MethodPost, "/device/token", "", req, &out); err != nil {
		return nil, err
	}
	if !IsSensorSecret(out.Secret) || out.SensorID == "" {
		return nil, errors.New("server returned an approval without a valid sensor id and secret")
	}
	return &out, nil
}

// sameOrigin refuses a URL that is not on this client's origin.
func (c *Client) sameOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("that is not an absolute URL")
	}
	if u.User != nil || strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host) != strings.ToLower(c.base) {
		return errors.New("that is not on the enrolled server's origin")
	}
	return nil
}

// Config fetches what this sensor should run.
func (c *Client) Config(ctx context.Context, secret string) (*Config, error) {
	var out Config
	if err := c.do(ctx, http.MethodGet, "/config", secret, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Checkin sends a heartbeat and, when req.Software or req.Containers is set,
// those full sets. A check-in that carries either is gzipped (see postJSON).
// A body over the server's caps is not sent: it is reported as the same 413
// the server would return, so the caller has one path for both.
func (c *Client) Checkin(ctx context.Context, secret string, req CheckinRequest) (*CheckinResponse, error) {
	var out CheckinResponse
	compress := req.Software != nil || req.Containers != nil
	if err := c.postJSON(ctx, "/checkin", secret, req, compress, MaxCheckinBytes, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Cluster sends a cluster sensor's full node and workload sets, gzipped.
// Like Checkin, a body over the server's caps is not sent but reported as
// the 413 the server would return.
func (c *Client) Cluster(ctx context.Context, secret string, req ClusterReport) (*ClusterReportResponse, error) {
	if len(req.Nodes) > MaxNodes || len(req.Workloads) > MaxWorkloads {
		return nil, fmt.Errorf("cluster report over the server's caps (%d nodes, %d workloads)", MaxNodes, MaxWorkloads)
	}
	var out ClusterReportResponse
	if err := c.postJSON(ctx, "/cluster", secret, req, true, MaxClusterBytes, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResetCompression lets the next large body try gzip again after a server
// refused it (the sensor calls it when the server's config changes, which an
// upgrade does).
func (c *Client) ResetCompression() { c.plainOnly.Store(false) }

// CompressionRefused reports whether this client has fallen back to
// uncompressed bodies.
func (c *Client) CompressionRefused() bool { return c.plainOnly.Load() }

func tooLarge() error {
	return &APIError{Status: http.StatusRequestEntityTooLarge, Message: "Payload too large (client-side)", Code: CodePayloadTooLarge}
}

// postJSON posts in as JSON. With compress, the body goes out as
// `Content-Encoding: gzip` and maxWire applies to the compressed bytes; the
// server inflates it to at most MaxDecodedBytes. A server that refuses gzip
// (415, or the 400 of a core that predates it) gets the same body again
// uncompressed, under maxWire, and every later body uncompressed too.
func (c *Client) postJSON(ctx context.Context, path, secret string, in any, compress bool, maxWire int, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	if len(body) > MaxDecodedBytes {
		return tooLarge()
	}
	if compress && !c.plainOnly.Load() {
		gz, err := gzipBytes(body)
		if err != nil {
			return err
		}
		if len(gz) > maxWire {
			return tooLarge()
		}
		err = c.doRaw(ctx, http.MethodPost, path, secret, gz, "gzip", out)
		if !encodingRefused(err) {
			return err
		}
		c.plainOnly.Store(true)
	}
	if len(body) > maxWire {
		return tooLarge()
	}
	return c.doRaw(ctx, http.MethodPost, path, secret, body, "", out)
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Results reports posture check results. At most MaxResults per call.
func (c *Client) Results(ctx context.Context, secret string, req ResultsRequest) (*ResultsResponse, error) {
	if len(req.Results) == 0 || len(req.Results) > MaxResults {
		return nil, errors.New("results must hold 1 to 500 entries")
	}
	var out ResultsResponse
	if err := c.do(ctx, http.MethodPost, "/results", secret, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Rotate replaces the sensor's secret with next, which the caller generated
// (NewSensorSecret) and saved before calling. It may be authenticated by the
// current secret, or — to confirm a rotation whose response was lost — by the
// previous secret inside its grace window with the same next.
//
// The returned Secret is the secret now current on the server: next, unless
// the server ignored next_secret and minted its own.
func (c *Client) Rotate(ctx context.Context, secret, next string) (*RotateResponse, error) {
	if !IsSensorSecret(next) {
		return nil, errors.New("next secret has the wrong shape")
	}
	var out RotateResponse
	if err := c.do(ctx, http.MethodPost, "/rotate", secret, RotateRequest{NextSecret: next}, &out); err != nil {
		return nil, err
	}
	switch {
	case out.Secret == "":
		out.Secret = next
	case !IsSensorSecret(out.Secret):
		return nil, errors.New("server returned a rotation response with an invalid secret")
	}
	return &out, nil
}

// FilesPrepare is step 1 of a file upload: the server either answers that it
// already holds these bytes (Unchanged) or where to upload them.
func (c *Client) FilesPrepare(ctx context.Context, secret string, req FilePrepareRequest) (*FilePrepareResponse, error) {
	var out FilePrepareResponse
	if err := c.do(ctx, http.MethodPost, "/files/prepare", secret, req, &out); err != nil {
		return nil, err
	}
	if !out.Unchanged && (out.ArtifactID == "" || out.UploadURL == "") {
		return nil, errors.New("server returned a prepare response without an artifact id and upload URL")
	}
	return &out, nil
}

// FilesComplete is step 3: the server reads the bytes back, hashes them and
// records the evidence.
func (c *Client) FilesComplete(ctx context.Context, secret string, req FileCompleteRequest) (*FileCompleteResponse, error) {
	var out FileCompleteResponse
	if err := c.do(ctx, http.MethodPost, "/files/complete", secret, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportCollection sends what one profile run collected and skipped.
func (c *Client) ReportCollection(ctx context.Context, secret string, req CollectionReport) (*CollectionReportResponse, error) {
	var out CollectionReportResponse
	if err := c.do(ctx, http.MethodPost, "/collections", secret, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ValidateUploadURL checks a signed upload URL from /files/prepare: an
// absolute https URL (http only to a loopback host when
// allowInsecureLocalhost), with no credentials in it.
func ValidateUploadURL(raw string, allowInsecureLocalhost bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" {
		return nil, errors.New("upload URL is not an absolute URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowInsecureLocalhost || !isLoopbackHost(u.Hostname()) {
			return nil, errors.New("upload URL must use https")
		}
	default:
		return nil, errors.New("upload URL must use https")
	}
	return u, nil
}

// Upload is step 2: PUT the bytes to the signed Storage URL from prepare. That
// URL is on another origin (episki's storage), so it gets its own request:
// no Authorization header (the URL's token is the credential), no redirects.
func (c *Client) Upload(ctx context.Context, uploadURL string, allowInsecureLocalhost bool, body []byte, contentType string) error {
	u, err := ValidateUploadURL(uploadURL, allowInsecureLocalhost)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("x-upsert", "false")
	req.Header.Set("User-Agent", version.UserAgent())
	resp, err := c.http.Do(req)
	if err != nil {
		// Never echo the URL: its query string is the upload token.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("upload: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &APIError{Status: resp.StatusCode, Message: "upload refused by storage"}
	}
	return nil
}

// NewSensorSecret generates a secret in the server's format: "eps_" plus 32
// random bytes, base64url without padding.
func NewSensorSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "eps_" + base64.RawURLEncoding.EncodeToString(b), nil
}

func (c *Client) do(ctx context.Context, method, path, secret string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	return c.doRaw(ctx, method, path, secret, body, "", out)
}

func (c *Client) doRaw(ctx context.Context, method, path, secret string, body []byte, encoding string, out any) error {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+apiPrefix+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", version.UserAgent())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error includes the URL only, never headers.
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("%s %s: reading response: %w", method, path, err)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("%s %s: response larger than %d bytes", method, path, maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return parseAPIError(resp.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: decoding response: %w", method, path, err)
	}
	return nil
}
