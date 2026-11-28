package protocol_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/episki/sensor/internal/fakecore"
	"github.com/episki/sensor/internal/protocol"
)

func host() protocol.HostFacts {
	return protocol.HostFacts{Hostname: "h1", HardwareUUID: "uuid-1"}
}

func TestValidateServer(t *testing.T) {
	good := map[string]bool{
		"https://app.example.com":      false,
		"https://app.example.com/":     false,
		"https://app.example.com:8443": false,
		"http://localhost:3000":        true,
		"http://127.0.0.1:3000":        true,
		"http://[::1]:3000":            true,
	}
	for s, insecure := range good {
		if _, err := protocol.ValidateServer(s, insecure); err != nil {
			t.Errorf("ValidateServer(%q) = %v", s, err)
		}
	}
	bad := []struct {
		url      string
		insecure bool
	}{
		{"http://app.example.com", false},
		{"http://app.example.com", true}, // insecure only for loopback
		{"http://localhost:3000", false},
		{"ftp://app.example.com", false},
		{"https://user:pw@app.example.com", false},
		{"https://app.example.com/api", false},
		{"https://app.example.com/?x=1", false},
		{"app.example.com", false},
		{"", false},
		{"http://localhost.evil.example:80", true},
	}
	for _, b := range bad {
		if _, err := protocol.ValidateServer(b.url, b.insecure); err == nil {
			t.Errorf("ValidateServer(%q, %v) accepted", b.url, b.insecure)
		}
	}
	if got, _ := protocol.ValidateServer("https://app.example.com/", false); got != "https://app.example.com" {
		t.Errorf("normalised = %q", got)
	}
}

func TestFullFlowAgainstFakeCore(t *testing.T) {
	ctx := context.Background()
	token := fakecore.NewToken()
	core := fakecore.New(token)
	defer core.Close()
	origin, err := protocol.ValidateServer(core.URL(), true)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewClient(origin)

	// Enroll: bad token shape never leaves the host; unknown token is a 401.
	if _, err := c.Enroll(ctx, protocol.EnrollRequest{Token: "nope", Host: host()}); err == nil {
		t.Fatal("malformed token accepted")
	}
	if _, err := c.Enroll(ctx, protocol.EnrollRequest{Token: fakecore.NewToken(), Host: host()}); !protocol.IsUnauthorized(err) {
		t.Fatalf("unknown token err = %v", err)
	}
	enr, err := c.Enroll(ctx, protocol.EnrollRequest{Token: token, Host: host()})
	if err != nil {
		t.Fatal(err)
	}
	secret := enr.Secret

	// Config.
	cfg, err := c.Config(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SensorID != enr.SensorID || len(cfg.Osquery.Schedule) == 0 || cfg.PolicyVersion == "" || cfg.CheckinIntervalSeconds != 900 {
		t.Fatalf("config = %+v", cfg)
	}

	// Heartbeat (software omitted) vs snapshot (software present, even empty).
	if _, err := c.Checkin(ctx, secret, protocol.CheckinRequest{Host: host()}); err != nil {
		t.Fatal(err)
	}
	empty := []protocol.SoftwareItem{}
	resp, err := c.Checkin(ctx, secret, protocol.CheckinRequest{Host: host(), Software: &empty})
	if err != nil {
		t.Fatal(err)
	}
	if resp.SoftwareCount == nil || *resp.SoftwareCount != 0 || resp.NextCheckinSeconds != 900 {
		t.Fatalf("checkin resp = %+v", resp)
	}
	got := core.Snapshot()
	if got[0].HasSoftware || !got[1].HasSoftware {
		t.Fatalf("heartbeat/snapshot distinction lost: %+v", got)
	}

	// 413 from the server carries the stable code.
	core.MaxBody = 200
	big := []protocol.SoftwareItem{{Name: strings.Repeat("x", 400)}}
	_, err = c.Checkin(ctx, secret, protocol.CheckinRequest{Host: host(), Software: &big})
	if !protocol.IsPayloadTooLarge(err) || !strings.Contains(err.Error(), protocol.CodePayloadTooLarge) {
		t.Fatalf("413 err = %v", err)
	}
	core.MaxBody = 4 << 20

	// 400 surfaces the field.
	_, err = c.Checkin(ctx, secret, protocol.CheckinRequest{Host: protocol.HostFacts{Hostname: "h"}})
	if err == nil || !strings.Contains(err.Error(), "host.hardware_uuid") {
		t.Fatalf("400 err = %v", err)
	}

	// Rotate to a sensor-proposed secret: the server returns no secret, and
	// the client reports the proposed one as current.
	next, err := protocol.NewSensorSecret()
	if err != nil || !protocol.IsSensorSecret(next) {
		t.Fatalf("NewSensorSecret = %q, %v", next, err)
	}
	if _, err := c.Rotate(ctx, secret, secret); err == nil {
		t.Fatal("rotating to the current secret was accepted")
	}
	rot, err := c.Rotate(ctx, secret, next)
	if err != nil {
		t.Fatal(err)
	}
	if rot.Secret != next || !core.SecretIs(enr.SensorID, next) {
		t.Fatal("proposed secret not adopted")
	}
	if _, err := c.Config(ctx, rot.Secret); err != nil {
		t.Fatalf("new secret rejected: %v", err)
	}
	if _, err := c.Config(ctx, secret); err != nil {
		t.Fatalf("old secret rejected inside grace: %v", err)
	}
	// A retry by the previous secret naming the same next_secret is a no-op
	// success (the lost-response case); naming anything else is a 409.
	if again, err := c.Rotate(ctx, secret, next); err != nil || again.Secret != next || core.Rotations != 1 || core.Confirmations != 1 {
		t.Fatalf("retry: %+v %v rotations=%d", again, err, core.Rotations)
	}
	other, _ := protocol.NewSensorSecret()
	if _, err := c.Rotate(ctx, secret, other); !protocol.IsRotateRequiresCurrent(err) {
		t.Fatalf("rotate with previous to a new secret err = %v", err)
	}
	if !core.SecretIs(enr.SensorID, next) {
		t.Fatal("previous secret changed the current one")
	}
	// Past the grace window the old secret is dead.
	core.Now = func() time.Time { return time.Now().Add(fakecore.Grace + time.Minute) }
	if _, err := c.Config(ctx, secret); !protocol.IsUnauthorized(err) {
		t.Fatalf("old secret after grace err = %v", err)
	}

	// Revoked: 401 everywhere.
	core.Revoke(enr.SensorID)
	_, err = c.Checkin(ctx, rot.Secret, protocol.CheckinRequest{Host: host()})
	if !protocol.IsUnauthorized(err) {
		t.Fatalf("revoked err = %v", err)
	}
	if protocol.IsRetryable(err) {
		t.Fatal("401 must not be retryable")
	}
}

func TestFlagOffIs404(t *testing.T) {
	token := fakecore.NewToken()
	core := fakecore.New(token)
	defer core.Close()
	c := protocol.NewClient(core.URL())
	enr, err := c.Enroll(context.Background(), protocol.EnrollRequest{Token: token, Host: host()})
	if err != nil {
		t.Fatal(err)
	}
	core.FlagOff = true
	if _, err := c.Config(context.Background(), enr.Secret); !protocol.IsNotFound(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestClientSideOversizeIs413WithoutSending(t *testing.T) {
	core := fakecore.New(fakecore.NewToken())
	defer core.Close()
	c := protocol.NewClient(core.URL())
	items := make([]protocol.SoftwareItem, 20000)
	for i := range items {
		items[i] = protocol.SoftwareItem{Name: strings.Repeat("n", 300)}
	}
	_, err := c.Checkin(context.Background(), "eps_"+strings.Repeat("a", 43), protocol.CheckinRequest{Host: host(), Software: &items})
	if !protocol.IsPayloadTooLarge(err) {
		t.Fatalf("err = %v", err)
	}
	if len(core.Snapshot()) != 0 {
		t.Fatal("oversized body was sent")
	}
}

func TestErrorsNeverEchoSecrets(t *testing.T) {
	e := &protocol.APIError{Status: 400, Message: "bad eps_" + strings.Repeat("a", 43)}
	if strings.Contains(e.Error(), strings.Repeat("a", 43)) {
		t.Fatal("secret echoed in error")
	}
}

func TestValidateUploadURL(t *testing.T) {
	for raw, insecure := range map[string]bool{
		"https://abc.supabase.co/storage/v1/object/upload/sign/evidence/ws/x?token=t": false,
		"http://127.0.0.1:54321/storage/v1/object/upload/sign/evidence/x?token=t":     true,
	} {
		if _, err := protocol.ValidateUploadURL(raw, insecure); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://abc.supabase.co/x", "http://127.0.0.1/x", "ftp://abc/x", "/relative?token=t",
		"https://user:pw@abc.supabase.co/x", "file:///etc/shadow",
	} {
		if _, err := protocol.ValidateUploadURL(raw, false); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
	if _, err := protocol.ValidateUploadURL("http://storage.example.com/x", true); err == nil {
		t.Error("insecure upload to a non-loopback host accepted")
	}
}

func TestUploadSendsNoCredentialAndFollowsNoRedirect(t *testing.T) {
	var sawAuth, redirected bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		if r.URL.Path == "/elsewhere" {
			redirected = true
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		if r.Method != http.MethodPut || r.Header.Get("x-upsert") != "false" || r.Header.Get("Content-Type") != "text/plain" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := protocol.NewClient("https://app.example.com")
	if err := c.Upload(context.Background(), srv.URL+"/ok?token=t", true, []byte("x"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	err := c.Upload(context.Background(), srv.URL+"/redirect?token=secret-token", true, []byte("x"), "text/plain")
	if err == nil || redirected {
		t.Fatalf("redirect followed (err %v)", err)
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("error echoes the upload token: %v", err)
	}
	if sawAuth {
		t.Fatal("upload carried an Authorization header")
	}
}

func TestResultsAgainstFakeCore(t *testing.T) {
	ctx := context.Background()
	token := fakecore.NewToken()
	core := fakecore.New(token)
	defer core.Close()
	c := protocol.NewClient(core.URL())
	enr, err := c.Enroll(ctx, protocol.EnrollRequest{Token: token, Host: host()})
	if err != nil {
		t.Fatal(err)
	}
	details := "FileVault is off."
	resp, err := c.Results(ctx, enr.Secret, protocol.ResultsRequest{
		PolicyVersion: "episki-baseline-0123456789abcdef",
		Results: []protocol.CheckResult{
			{CheckID: "disk_encryption", Status: "fail", Details: &details, Observed: map[string]any{"filevault": "off"}, ObservedAt: "2026-11-28T12:00:00Z"},
			{CheckID: "screen_lock", Status: "error"},
			{CheckID: "future_check", Status: "pass"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Accepted != 2 || len(resp.Ignored) != 1 || resp.Ignored[0] != "future_check" {
		t.Fatalf("resp = %+v", resp)
	}
	reports := core.ResultReports()
	if len(reports) != 1 || reports[0].Results[0].Status != "fail" || reports[0].Results[0].Observed["filevault"] != "off" {
		t.Fatalf("reports = %+v", reports)
	}

	// A bad status is the server's 400, naming the field.
	if _, err := c.Results(ctx, enr.Secret, protocol.ResultsRequest{Results: []protocol.CheckResult{{CheckID: "firewall", Status: "ok"}}}); err == nil || !strings.Contains(err.Error(), "results.0.status") {
		t.Fatalf("bad status err = %v", err)
	}
	// An empty report never leaves the host.
	if _, err := c.Results(ctx, enr.Secret, protocol.ResultsRequest{}); err == nil {
		t.Fatal("empty results sent")
	}
	// A core from before EAOS-317.
	core.SetResultsNotImplemented(true)
	if _, err := c.Results(ctx, enr.Secret, protocol.ResultsRequest{Results: []protocol.CheckResult{{CheckID: "firewall", Status: "pass"}}}); !protocol.IsResultsNotImplemented(err) {
		t.Fatalf("501 err = %v", err)
	}
}

func TestClusterReportOversizeIs413WithoutSending(t *testing.T) {
	core := fakecore.New(fakecore.NewToken())
	defer core.Close()
	c := protocol.NewClient(core.URL())
	workloads := make([]protocol.ClusterWorkload, protocol.MaxWorkloads)
	for i := range workloads {
		workloads[i] = protocol.ClusterWorkload{UID: strings.Repeat("0", 36), Kind: protocol.KindPod, Namespace: "default", Name: strings.Repeat("n", 253), Images: []string{strings.Repeat("i", 100)}}
	}
	_, err := c.Cluster(context.Background(), "eps_"+strings.Repeat("a", 43), protocol.ClusterReport{Nodes: []protocol.ClusterNode{}, Workloads: workloads})
	if !protocol.IsPayloadTooLarge(err) {
		t.Fatalf("err = %v", err)
	}
	if len(core.ClusterSnapshot()) != 0 {
		t.Fatal("oversized report was sent")
	}
	// Over the item caps it is refused before it is even marshalled.
	_, err = c.Cluster(context.Background(), "eps_"+strings.Repeat("a", 43), protocol.ClusterReport{Nodes: make([]protocol.ClusterNode, protocol.MaxNodes+1)})
	if err == nil {
		t.Fatal("a report over the node cap was accepted")
	}
}

func TestCheckinOmitsUnsetContainersAndCluster(t *testing.T) {
	raw, err := json.Marshal(protocol.CheckinRequest{Host: host()})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"containers", "cluster", "cloud_resource_id"} {
		if strings.Contains(string(raw), `"`+k+`"`) {
			t.Fatalf("%s present in a heartbeat: %s", k, raw)
		}
	}
}
