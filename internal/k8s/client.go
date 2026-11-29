// Package k8s is the in-cluster collector behind `episki-sensor k8s`: a
// read-only client for the Kubernetes API, and the mapping from what it
// lists to the cluster facts, nodes and workloads episki records.
//
// It speaks the API with net/http and encoding/json rather than client-go.
// The collector needs a dozen GET and LIST calls and a handful of fields from
// each object; client-go would add tens of megabytes of dependencies (and
// their advisories) to a binary whose contribution rule is "standard library
// and golang.org/x/sys only", for informers and caches it would not use.
//
// The client can reach only the paths in allowedPaths. Secrets and
// ConfigMaps are not among them, so even a bug elsewhere in the sensor
// cannot read them through this client; the Helm chart's ClusterRole does
// not grant them either, and packaging/helm's test holds it to that.
package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/episki/sensor/internal/version"
)

// The service account's mount, as the kubelet writes it into every pod that
// does not opt out (automountServiceAccountToken).
const (
	ServiceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	tokenFile         = ServiceAccountDir + "/token"
	caFile            = ServiceAccountDir + "/ca.crt"
)

// Bounds on what the client reads.
const (
	// pageSize is each LIST call's limit; the API server pages with continue.
	pageSize = 500
	// maxPageBytes caps one response. A page of 500 large pods is a few MB.
	maxPageBytes = 64 * 1024 * 1024
	// MaxListItems caps one LIST across its pages, so a cluster far beyond
	// what the server accepts cannot make the sensor hold an unbounded list.
	MaxListItems = 200_000
	// requestTimeout bounds one request.
	requestTimeout = 60 * time.Second
)

// API paths the collector reads. Every one is cluster-wide and read-only,
// and each is granted get/list/watch by the chart's ClusterRole (watch is
// not used).
const (
	PathVersion             = "/version"
	PathKubeSystem          = "/api/v1/namespaces/kube-system"
	PathNodes               = "/api/v1/nodes"
	PathNamespaces          = "/api/v1/namespaces"
	PathPods                = "/api/v1/pods"
	PathNetworkPolicies     = "/apis/networking.k8s.io/v1/networkpolicies"
	PathDeployments         = "/apis/apps/v1/deployments"
	PathStatefulSets        = "/apis/apps/v1/statefulsets"
	PathDaemonSets          = "/apis/apps/v1/daemonsets"
	PathReplicaSets         = "/apis/apps/v1/replicasets"
	PathJobs                = "/apis/batch/v1/jobs"
	PathCronJobs            = "/apis/batch/v1/cronjobs"
	PathClusterRoleBindings = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
	PathRoleBindings        = "/apis/rbac.authorization.k8s.io/v1/rolebindings"
)

// allowedPaths is the whole of what this client may request. It is an exact
// match, not a prefix: /api/v1/namespaces/kube-system is allowed,
// /api/v1/namespaces/kube-system/secrets is not.
var allowedPaths = map[string]bool{
	PathVersion: true, PathKubeSystem: true, PathNodes: true, PathNamespaces: true,
	PathPods: true, PathNetworkPolicies: true, PathDeployments: true, PathStatefulSets: true,
	PathDaemonSets: true, PathReplicaSets: true, PathJobs: true, PathCronJobs: true,
	PathClusterRoleBindings: true, PathRoleBindings: true,
}

// AllowedPaths returns every path the client may request, sorted
// (packaging/helm's test holds the chart's ClusterRole to exactly these).
func AllowedPaths() []string {
	out := make([]string, 0, len(allowedPaths))
	for p := range allowedPaths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ErrPathNotAllowed means a request named a path outside allowedPaths.
var ErrPathNotAllowed = errors.New("k8s: path is not one the collector may read")

// ErrTooManyItems means a LIST went past MaxListItems.
var ErrTooManyItems = errors.New("k8s: list exceeded the collector's item cap")

// Client reads the Kubernetes API.
type Client struct {
	base  string
	http  *http.Client
	token func() (string, error)
}

// InCluster builds a client from the pod's environment: the API server's
// service address (KUBERNETES_SERVICE_HOST / _PORT), the service account's
// CA, and its token, re-read on every request because the kubelet rotates a
// bound token (hourly by default) by replacing the file.
func InCluster(getenv func(string) string) (*Client, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	host, port := strings.TrimSpace(getenv("KUBERNETES_SERVICE_HOST")), strings.TrimSpace(getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return nil, errors.New("not running in a Kubernetes pod (KUBERNETES_SERVICE_HOST / KUBERNETES_SERVICE_PORT are not set)")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("KUBERNETES_SERVICE_PORT %q is not a port", port)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("reading the service account CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificate", caFile)
	}
	if _, err := readToken(tokenFile); err != nil {
		return nil, err
	}
	tr := &http.Transport{
		// The API server is reached directly at its service address; the
		// service account token is never handed to a proxy.
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConns:        4,
	}
	return NewClient("https://"+net.JoinHostPort(host, port), &http.Client{Transport: tr}, func() (string, error) { return readToken(tokenFile) }), nil
}

func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading the service account token: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" || len(t) > 16*1024 || strings.ContainsAny(t, "\r\n") {
		return "", errors.New("the service account token is empty or malformed")
	}
	return t, nil
}

// NewClient builds a client for base (https://host:port) with h and a token
// source (tests point it at an httptest server).
func NewClient(base string, h *http.Client, token func() (string, error)) *Client {
	cp := *h
	if cp.Timeout == 0 {
		cp.Timeout = requestTimeout
	}
	// Never follow redirects: the API server does not send them, and the
	// bearer token must not go anywhere else.
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: strings.TrimRight(base, "/"), http: &cp, token: token}
}

// APIError is a non-2xx answer from the API server.
type APIError struct {
	Path    string
	Status  int
	Reason  string
	Message string
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("GET %s: %d", e.Path, e.Status)
	if e.Reason != "" {
		s += " " + e.Reason
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	return s
}

// IsForbidden reports whether err is the API server refusing the service
// account (the chart's ClusterRole lacks a rule, or was edited).
func IsForbidden(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusForbidden
}

// Get reads one object (or /version) into out.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.get(ctx, path, nil, out)
}

func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	if !allowedPaths[path] {
		return fmt.Errorf("%w: %s", ErrPathNotAllowed, path)
	}
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	tok, err := c.token()
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", version.UserAgent())
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil {
		return fmt.Errorf("GET %s: reading response: %w", path, err)
	}
	if len(data) > maxPageBytes {
		return fmt.Errorf("GET %s: response larger than %d bytes", path, maxPageBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &APIError{Path: path, Status: resp.StatusCode, Reason: http.StatusText(resp.StatusCode)}
		var st struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		}
		if json.Unmarshal(data, &st) == nil {
			if st.Reason != "" {
				e.Reason = st.Reason
			}
			e.Message = st.Message
		}
		if len(e.Reason) > 64 {
			e.Reason = e.Reason[:64]
		}
		if len(e.Message) > 300 {
			e.Message = e.Message[:300]
		}
		return e
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("GET %s: decoding response: %w", path, err)
	}
	return nil
}

// list pages through a LIST of path and calls fn for every item, failing
// once more than MaxListItems have been seen. An expired continue token
// (410) is an error like any other: the caller sends nothing partial and
// tries again next cycle.
func list[T any](ctx context.Context, c *Client, path string, fn func(T)) error {
	cont, seen := "", 0
	for {
		q := url.Values{"limit": {strconv.Itoa(pageSize)}}
		if cont != "" {
			q.Set("continue", cont)
		}
		var page struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []T `json:"items"`
		}
		if err := c.get(ctx, path, q, &page); err != nil {
			return err
		}
		seen += len(page.Items)
		if seen > MaxListItems {
			return fmt.Errorf("%w: %s has more than %d items", ErrTooManyItems, path, MaxListItems)
		}
		for _, it := range page.Items {
			fn(it)
		}
		if page.Metadata.Continue == "" {
			return nil
		}
		if page.Metadata.Continue == cont {
			return fmt.Errorf("GET %s: the API server repeated a continue token", path)
		}
		cont = page.Metadata.Continue
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}
