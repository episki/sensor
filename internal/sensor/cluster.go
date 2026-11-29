package sensor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/k8s"
	"github.com/episki/sensor/internal/protocol"
	"github.com/episki/sensor/internal/version"
)

// ClusterSource is the in-cluster collector (k8s.Collector; a fake in tests).
type ClusterSource interface {
	// Identity is the cluster as host facts, for enrollment.
	Identity(ctx context.Context) (protocol.HostFacts, error)
	// Collect reads the whole cluster.
	Collect(ctx context.Context) (*k8s.Snapshot, error)
}

// ClusterEnrollment is how a cluster sensor without credentials enrolls
// itself. It enrolls only when the store holds no credentials at all: a
// sensor whose credentials the server rejects (revoked in episki) waits for
// an operator, exactly as a host sensor does, rather than undoing the
// revocation with the token.
type ClusterEnrollment struct {
	Server                 string
	AllowInsecureLocalhost bool
	// Token reads the enrollment token on each attempt. The chart mounts it
	// from a Kubernetes Secret, which the kubelet updates in place, so a
	// replaced token is picked up without a restart.
	Token func() (string, error)
}

// ClusterState is what a cluster sensor adds to the status file.
type ClusterState struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	// Nodes and Workloads are what the last collection listed.
	Nodes     int `json:"nodes"`
	Workloads int `json:"workloads"`
	// SummarySent: the last check-in carried the cluster summary.
	SummarySent bool `json:"summary_sent"`
	// LastReportAt is the last accepted POST /cluster, with its counts.
	LastReportAt        time.Time `json:"last_report_at,omitzero"`
	LastReportNodes     int       `json:"last_report_nodes,omitempty"`
	LastReportWorkloads int       `json:"last_report_workloads,omitempty"`
	// Problems say what the last collection could not read, or why it sent
	// no report.
	Problems []string `json:"problems,omitempty"`
	// ReportRefused is set while the server refuses reports (409 / 413).
	ReportRefused string `json:"report_refused,omitempty"`
}

// clusterRefusedWait is how long a cluster sensor waits before posting a
// report the server refused for a reason the next cycle will not change
// (the asset is not a cluster; the body is over the server's cap).
const clusterRefusedWait = 6 * time.Hour

// clusterCycle is Cycle for an in-cluster sensor: no osquery, no posture, no
// file collection. It checks in with the cluster as the host and its
// summary, then posts the node and workload sets.
func (s *Sensor) clusterCycle(ctx context.Context) time.Duration {
	if err := s.ensureCreds(); err != nil {
		if errors.Is(err, creds.ErrNotEnrolled) {
			return s.clusterEnroll(ctx)
		}
		s.recordError(err)
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	if s.unsaved {
		s.persist("retrying save of rotated secret")
	}
	if s.cfg == nil {
		if err := s.fetchConfig(ctx); err != nil {
			return s.failure(err)
		}
	}
	s.maybeRotate(ctx)

	snap, err := s.d.Cluster.Collect(ctx)
	if err != nil {
		// Without the cluster's identity there is nothing to report as: no
		// check-in, so the server's "not reporting" finding tells the admin.
		s.recordError(fmt.Errorf("reading the cluster: %w", err))
		return s.backoff.Next()
	}
	if s.creds.HardwareUUID != "" && snap.Host.HardwareUUID != s.creds.HardwareUUID {
		s.recordError(fmt.Errorf("this sensor's credentials were issued for another cluster (kube-system uid %s, now %s); not reporting: uninstall the credentials and re-enroll", s.creds.HardwareUUID, snap.Host.HardwareUUID))
		return Jitter(rejectedWait, 0.2, s.d.Rand)
	}
	st := &ClusterState{Name: snap.Host.Hostname, Nodes: snap.Nodes, Workloads: snap.Workloads, Problems: snap.Problems, SummarySent: snap.Summary != nil}
	if snap.Summary != nil {
		st.Version = snap.Summary.Version
	}
	if prev := s.state.Cluster; prev != nil {
		st.LastReportAt, st.LastReportNodes, st.LastReportWorkloads, st.ReportRefused = prev.LastReportAt, prev.LastReportNodes, prev.LastReportWorkloads, prev.ReportRefused
	}
	s.state.Cluster = st
	for _, p := range snap.Problems {
		s.d.Log.Warn("cluster collection incomplete", "problem", p)
	}
	if snap.Dropped > 0 {
		s.d.Log.Warn("objects without a valid uid or name were left out", "count", snap.Dropped)
	}

	req := protocol.CheckinRequest{Host: snap.Host, SensorVersion: strPtr(version.Version), Cluster: snap.Summary}
	resp, err := s.sendCheckin(ctx, req)
	if err != nil {
		return s.failure(fmt.Errorf("check-in: %w", err))
	}
	s.backoff.Reset()
	s.state.CredentialsRejected = false
	s.state.LastError = ""
	s.state.LastCheckinAt = s.d.Now()
	s.d.Log.Info("checked in", "cluster", snap.Host.Hostname, "summary_sent", snap.Summary != nil, "nodes", snap.Nodes, "workloads", snap.Workloads)

	s.maybeReportCluster(ctx, snap)

	if resp.PolicyVersion != "" && s.cfg != nil && resp.PolicyVersion != s.cfg.PolicyVersion {
		s.d.Log.Info("server policy changed; refetching config", "policy_version", resp.PolicyVersion)
		s.cfg = nil
		return Jitter(5*time.Second, 0.5, s.d.Rand)
	}
	next := time.Duration(resp.NextCheckinSeconds) * time.Second
	if next <= 0 && s.cfg != nil {
		next = time.Duration(s.cfg.CheckinIntervalSeconds) * time.Second
	}
	return Jitter(s.interval(next), 0.1, s.d.Rand)
}

// maybeReportCluster posts the node and workload sets after a successful
// check-in. It never fails the cycle: the check-in already went out, and a
// report that does not is retried on a later cycle. A snapshot without a
// whole report sends nothing, because whatever a report omits is marked
// stale.
func (s *Sensor) maybeReportCluster(ctx context.Context, snap *k8s.Snapshot) {
	st := s.state.Cluster
	if snap.Report == nil {
		s.d.Log.Warn("not sending nodes and workloads this cycle: the set is incomplete or over the server's caps")
		return
	}
	now := s.d.Now()
	if now.Before(s.nextClusterTry) {
		return
	}
	var resp *protocol.ClusterReportResponse
	err := s.withAuth(func(secret string) error {
		var e error
		resp, e = s.client.Cluster(ctx, secret, *snap.Report)
		return e
	})
	s.noteCompression()
	switch {
	case err == nil:
		st.LastReportAt, st.LastReportNodes, st.LastReportWorkloads, st.ReportRefused = now, len(snap.Report.Nodes), len(snap.Report.Workloads), ""
		s.d.Log.Info("cluster report sent", "nodes", resp.Nodes, "workloads", resp.Workloads, "stale", resp.Stale)
	case protocol.IsNotCluster(err):
		st.ReportRefused = "the server says this sensor's asset is not a Kubernetes cluster"
		s.nextClusterTry = now.Add(clusterRefusedWait)
		s.d.Log.Error("the server refused the cluster report: this sensor's asset in episki is not a k8s_cluster (merged into another asset?); retrying in 6 hours", "err", err)
	case protocol.IsPayloadTooLarge(err):
		st.ReportRefused = "the report is larger than the server accepts"
		s.nextClusterTry = now.Add(clusterRefusedWait)
		s.d.Log.Error("the cluster report is too large for the server; not sending nodes and workloads for 6 hours", "nodes", len(snap.Report.Nodes), "workloads", len(snap.Report.Workloads))
	default:
		s.d.Log.Warn("cluster report not sent; retrying next cycle", "err", err)
	}
}

// clusterEnroll enrolls a cluster sensor that holds no credentials, with the
// token the chart mounted. Re-enrollment keys on the cluster's identity
// (host.hardware_uuid: the kube-system namespace's uid), so a pod that lost
// its credentials (an emptyDir state volume, a deleted PVC) lands on the same
// asset, and the server retires the sensor it replaces.
func (s *Sensor) clusterEnroll(ctx context.Context) time.Duration {
	e := s.d.ClusterEnroll
	if e == nil {
		s.d.Log.Warn("not enrolled; waiting for credentials", "store", s.d.Store.Location())
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	now := s.d.Now()
	if now.Before(s.nextEnrollTry) {
		return Jitter(min(s.nextEnrollTry.Sub(now), rejectedWait), 0.1, s.d.Rand)
	}
	token, err := e.Token()
	if err != nil {
		s.recordError(fmt.Errorf("not enrolled and no enrollment token: %w", err))
		return Jitter(notEnrolledWait, 0.2, s.d.Rand)
	}
	host, err := s.d.Cluster.Identity(ctx)
	if err != nil {
		s.recordError(fmt.Errorf("enrolling: %w", err))
		return s.backoff.Next()
	}
	c, err := Enroll(ctx, EnrollOptions{Server: e.Server, Token: token, AllowInsecureLocalhost: e.AllowInsecureLocalhost, Host: &host}, s.d)
	if errors.Is(err, ErrCredentialsNotSaved) && c != nil {
		// The server enrolled this sensor (spending a token use and retiring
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
		s.recordError(fmt.Errorf("enrolling: %w", err))
		if errors.Is(err, ErrTokenRefused) {
			// Unknown, expired, revoked or used up: a new token in the
			// Secret is picked up on the next attempt.
			s.nextEnrollTry = now.Add(rejectedWait)
			return Jitter(rejectedWait, 0.2, s.d.Rand)
		}
		return s.backoff.Next()
	}
	s.backoff.Reset()
	s.state.LastError = ""
	s.d.Log.Info("cluster sensor enrolled", "sensor_id", c.SensorID, "cluster", host.Hostname)
	return Jitter(5*time.Second, 0.5, s.d.Rand)
}
