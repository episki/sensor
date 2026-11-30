package sensor

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/fakecore"
	"github.com/episki/sensor/internal/k8s"
	"github.com/episki/sensor/internal/k8s/k8sfake"
	"github.com/episki/sensor/internal/protocol"
)

const kubeSystemUID = "5f0e0c1a-0000-4000-8000-0000000000aa"

type clusterHarness struct {
	token string
	core  *fakecore.Core
	api   *k8sfake.API
	store *creds.MemoryStore
	now   time.Time
	deps  Deps
}

// newClusterHarness is an unenrolled cluster sensor against a fake core and
// a fake API server holding k8sfake's default cluster.
func newClusterHarness(t *testing.T) *clusterHarness {
	t.Helper()
	h := &clusterHarness{token: fakecore.NewToken(), api: k8sfake.New(), store: creds.NewMemoryStore(), now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h.core = fakecore.New(h.token)
	t.Cleanup(h.core.Close)
	t.Cleanup(h.api.Close)
	h.deps = Deps{
		Store:      h.store,
		Config:     &config.Config{RotateIntervalHours: 24 * 7, QueryTimeoutSeconds: 5},
		StateDir:   t.TempDir(),
		Now:        func() time.Time { return h.now },
		Rand:       func() float64 { return 0 },
		Cluster:    &k8s.Collector{API: h.api.Client(), ClusterName: "prod", CloudResourceID: "arn:aws:eks:us-east-1:123456789012:cluster/prod"},
		SelfEnroll: tokenEnrollment(h.core.URL(), func() string { return h.token }),
	}
	return h
}

// enrolled runs the enrolling cycle and returns the sensor.
func (h *clusterHarness) enrolled(t *testing.T) *Sensor {
	t.Helper()
	s := New(h.deps)
	if wait := s.Cycle(context.Background()); wait > 10*time.Second {
		t.Fatalf("enrolling cycle waited %v (err %q)", wait, s.state.LastError)
	}
	if _, err := h.store.Load(); err != nil {
		t.Fatalf("not enrolled: %v (%s)", err, s.state.LastError)
	}
	return s
}

func TestClusterSensorEnrollsChecksInAndReports(t *testing.T) {
	h := newClusterHarness(t)
	s := h.enrolled(t)
	enr := h.core.Enrolled()
	if len(enr) != 1 {
		t.Fatalf("enrollments = %d", len(enr))
	}
	host := enr[0]["host"].(map[string]any)
	if host["hardware_uuid"] != kubeSystemUID || host["hardware_type"] != "k8s_cluster" || host["hostname"] != "prod" || enr[0]["osquery_version"] != nil {
		t.Fatalf("enroll body = %+v", enr[0])
	}
	if c, _ := h.store.Load(); c.HardwareUUID != kubeSystemUID {
		t.Fatalf("stored hardware uuid = %q", c.HardwareUUID)
	}

	wait := s.Cycle(context.Background())
	if wait < 13*time.Minute || wait > 15*time.Minute {
		t.Fatalf("wait = %v (err %q)", wait, s.state.LastError)
	}
	got := h.core.Snapshot()
	if len(got) != 1 || got[0].Cluster == nil || got[0].HasSoftware || got[0].HasContainers {
		t.Fatalf("checkins = %+v", got)
	}
	if got[0].Cluster["version"] != "v1.30.4-eks-a737599" || got[0].Cluster["node_count"] != float64(2) || got[0].Cluster["workload_count"] != float64(7) {
		t.Fatalf("summary = %+v", got[0].Cluster)
	}
	ch := got[0].Body["host"].(map[string]any)
	if ch["cloud_resource_id"] != "arn:aws:eks:us-east-1:123456789012:cluster/prod" || ch["os_family"] != "other" {
		t.Fatalf("check-in host = %+v", ch)
	}
	reports := h.core.ClusterSnapshot()
	if len(reports) != 1 || reports[0].Nodes != 2 || reports[0].Workloads != 7 {
		t.Fatalf("reports = %+v", reports)
	}
	if st := s.state.Cluster; st == nil || st.LastReportNodes != 2 || !st.SummarySent || st.Version == "" {
		t.Fatalf("cluster state = %+v", st)
	}

	// Every cycle: a check-in with the summary, and the full sets again.
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	if got := h.core.Snapshot(); len(got) != 2 || got[1].Cluster == nil {
		t.Fatal("the summary must ride on every check-in")
	}
	if len(h.core.ClusterSnapshot()) != 2 {
		t.Fatal("the cluster report was not sent again")
	}
}

func TestClusterSensorReenrollsOntoTheSameIdentityAfterLosingCredentials(t *testing.T) {
	h := newClusterHarness(t)
	s := h.enrolled(t)
	first, _ := h.store.Load()
	_ = h.store.Delete() // an emptyDir after a pod restart
	h.now = h.now.Add(time.Minute)
	s.Cycle(context.Background())
	second, err := h.store.Load()
	if err != nil || second.SensorID == first.SensorID {
		t.Fatalf("did not re-enroll: %v", err)
	}
	enr := h.core.Enrolled()
	if len(enr) != 2 || enr[1]["host"].(map[string]any)["hardware_uuid"] != kubeSystemUID {
		t.Fatalf("enrollments = %+v", enr)
	}
	if !h.core.Sensor(first.SensorID).Revoked {
		t.Fatal("the server should have retired the earlier sensor on the same hardware_uuid")
	}
}

func TestClusterSensorDoesNotReenrollWhenRevoked(t *testing.T) {
	h := newClusterHarness(t)
	s := h.enrolled(t)
	c, _ := h.store.Load()
	h.core.Revoke(c.SensorID)
	wait := s.Cycle(context.Background())
	if wait < 45*time.Minute {
		t.Fatalf("wait = %v, want ~1h after a rejection", wait)
	}
	if len(h.core.Enrolled()) != 1 {
		t.Fatal("a revoked cluster sensor re-enrolled itself with the token, undoing the revocation")
	}
	if !s.state.CredentialsRejected {
		t.Fatal("rejection not recorded")
	}
}

func TestClusterSensorWithARefusedTokenWaits(t *testing.T) {
	h := newClusterHarness(t)
	unknown := fakecore.NewToken() // unknown to the server
	h.deps.SelfEnroll = tokenEnrollment(h.core.URL(), func() string { return unknown })
	s := New(h.deps)
	// The sources are re-read every minute, but no request goes out with a
	// key for an hour after a refusal.
	if wait := s.Cycle(context.Background()); wait > 2*time.Minute {
		t.Fatalf("wait = %v, want a short recheck after a refused token", wait)
	}
	if len(h.core.Enrolled()) != 0 || s.state.LastError == "" {
		t.Fatalf("enrollments=%d err=%q", len(h.core.Enrolled()), s.state.LastError)
	}
	// A replaced token is used once the wait is over.
	s.d.SelfEnroll = tokenEnrollment(h.core.URL(), func() string { return h.token })
	h.now = h.now.Add(10 * time.Minute)
	s.Cycle(context.Background())
	if len(h.core.Enrolled()) != 0 {
		t.Fatal("enrolled before the wait was over")
	}
	h.now = h.now.Add(time.Hour)
	s.Cycle(context.Background())
	if len(h.core.Enrolled()) != 1 {
		t.Fatalf("did not enroll with the new token: %s", s.state.LastError)
	}
}

func TestClusterIncompleteCollectionSendsNeitherSummaryNorReport(t *testing.T) {
	h := newClusterHarness(t)
	s := h.enrolled(t)
	h.api.SetFail(k8s.PathPods, http.StatusForbidden)
	s.Cycle(context.Background())
	got := h.core.Snapshot()
	if len(got) != 1 || got[0].Cluster != nil {
		t.Fatalf("want a check-in without the summary, got %+v", got)
	}
	if len(h.core.ClusterSnapshot()) != 0 {
		t.Fatal("a partial cluster report was posted")
	}
	if st := s.state.Cluster; st == nil || len(st.Problems) == 0 || st.SummarySent {
		t.Fatalf("cluster state = %+v", st)
	}
}

func TestClusterIdentityFailureSkipsTheCheckin(t *testing.T) {
	h := newClusterHarness(t)
	s := h.enrolled(t)
	h.api.SetFail(k8s.PathKubeSystem, http.StatusForbidden)
	s.Cycle(context.Background())
	if len(h.core.Snapshot()) != 0 {
		t.Fatal("checked in without the cluster's identity")
	}
	if s.state.LastError == "" || s.backoff.Failures() != 1 {
		t.Fatalf("err=%q failures=%d", s.state.LastError, s.backoff.Failures())
	}
}

func TestClusterIdentityChangeIsRefused(t *testing.T) {
	h := newClusterHarness(t)
	s := h.enrolled(t)
	h.api.SetSingle(k8s.PathKubeSystem, map[string]any{"metadata": k8sfake.Meta("6f0e0c1a-0000-4000-8000-0000000000bb", "", "kube-system")})
	s.Cycle(context.Background())
	if len(h.core.Snapshot()) != 0 {
		t.Fatal("reported another cluster with these credentials")
	}
}

func TestClusterReportRefusalsWaitSixHours(t *testing.T) {
	for _, status := range []int{http.StatusConflict, http.StatusRequestEntityTooLarge} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			h := newClusterHarness(t)
			s := h.enrolled(t)
			h.core.SetClusterRefusal(status)
			s.Cycle(context.Background())
			if len(h.core.Snapshot()) != 1 || s.state.LastError != "" {
				t.Fatalf("a refused report must not fail the cycle: %q", s.state.LastError)
			}
			if s.state.Cluster.ReportRefused == "" {
				t.Fatal("refusal not recorded")
			}
			h.core.SetClusterRefusal(0)
			h.now = h.now.Add(15 * time.Minute)
			s.Cycle(context.Background())
			if len(h.core.ClusterSnapshot()) != 0 {
				t.Fatal("retried a refused report before six hours")
			}
			h.now = h.now.Add(6 * time.Hour)
			s.Cycle(context.Background())
			if len(h.core.ClusterSnapshot()) != 1 || s.state.Cluster.ReportRefused != "" {
				t.Fatal("did not report again after the wait")
			}
		})
	}
}

func TestHostSensorIsRefusedAClusterReport(t *testing.T) {
	// The fake mirrors core: a sensor whose asset is not a cluster gets 409.
	h := newHarness(t)
	s := New(h.deps)
	s.Cycle(context.Background())
	c, _ := h.store.Load()
	_, err := s.client.Cluster(context.Background(), c.Secret, protocol.ClusterReport{Nodes: []protocol.ClusterNode{}, Workloads: []protocol.ClusterWorkload{}})
	if !protocol.IsNotCluster(err) {
		t.Fatalf("err = %v, want 409 sensor_not_cluster", err)
	}
}

func TestClusterSensorFallsBackToPlainBodiesOnAnOlderCore(t *testing.T) {
	h := newClusterHarness(t)
	h.core.SetGzip(fakecore.GzipUnsupported)
	s := h.enrolled(t)
	s.Cycle(context.Background())
	reports := h.core.ClusterSnapshot()
	if len(reports) != 1 || reports[0].Gzipped {
		t.Fatalf("reports = %+v", reports)
	}
	if !s.state.CompressionRefused {
		t.Fatal("fallback not recorded in state")
	}
	h.core.SetGzip(fakecore.GzipAccept)
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	if r := h.core.ClusterSnapshot(); len(r) != 2 || r[1].Gzipped {
		t.Fatal("gzip retried before the server's config changed")
	}
	// A config refetch (the server's policy changed) tries gzip again.
	s.cfg = nil
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	if r := h.core.ClusterSnapshot(); len(r) != 3 || !r[2].Gzipped || s.state.CompressionRefused {
		t.Fatalf("gzip not tried again after a config refetch: %+v", r[len(r)-1].Gzipped)
	}
}

// An enrollment whose credentials cannot be saved must not be repeated every
// cycle: each one spends a token use and retires the sensor before it.
func TestClusterEnrollmentWithAFailedSaveRunsFromMemory(t *testing.T) {
	h := newClusterHarness(t)
	h.store.FailSave = errors.New("read-only filesystem")
	s := New(h.deps)
	ctx := context.Background()
	s.Cycle(ctx) // enrolls; the save fails
	if len(h.core.Enrolled()) != 1 || !s.state.CredentialsUnsaved || s.state.LastError == "" {
		t.Fatalf("enrollments=%d state=%+v", len(h.core.Enrolled()), s.state)
	}
	for i := 0; i < 3; i++ {
		h.now = h.now.Add(15 * time.Minute)
		s.Cycle(ctx)
	}
	if len(h.core.Enrolled()) != 1 {
		t.Fatalf("enrolled %d times", len(h.core.Enrolled()))
	}
	if len(h.core.Snapshot()) != 3 || len(h.core.ClusterSnapshot()) != 3 {
		t.Fatal("did not check in on the credentials held in memory")
	}
	if !s.state.CredentialsUnsaved {
		t.Fatal("the failed save is not in status")
	}
	// Storage recovers: the next cycle saves them.
	h.store.FailSave = nil
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(ctx)
	if c, err := h.store.Load(); err != nil || c.SensorID != s.creds.SensorID || s.state.CredentialsUnsaved {
		t.Fatalf("not saved after recovery: %v %+v", err, s.state)
	}
	// From here on a missing store is an uninstall again.
	_ = h.store.Delete()
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(ctx)
	if len(h.core.Enrolled()) != 2 {
		t.Fatal("after a successful save, deleted credentials should lead to a new enrollment")
	}
}

// tokenEnrollment self-enrolls against server with whatever token returns.
func tokenEnrollment(server string, token func() string) *SelfEnrollment {
	return &SelfEnrollment{Resolve: func() (EnrollTarget, error) {
		return EnrollTarget{Server: server, AllowInsecureLocalhost: true, Token: token(), Source: "test"}, nil
	}}
}
