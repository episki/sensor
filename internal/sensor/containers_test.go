package sensor

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/episki/sensor/internal/fakecore"
	"github.com/episki/sensor/internal/hostfacts"
	"github.com/episki/sensor/internal/osquery"
)

const testContainerID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// dockerHarness is a harness whose host runs Docker with one container.
func dockerHarness(t *testing.T) *harness {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the server's pack has no Docker query for Windows")
	}
	h := newHarness(t)
	h.deps.DockerRunning = func() bool { return true }
	h.runner.docker = []osquery.Row{{"id": testContainerID, "name": "/web", "image": "nginx:1.27", "state": "running", "privileged": "1", "started_at": "2026-11-28T10:00:00.5Z"}}
	h.runner.dockerPorts = []osquery.Row{{"id": testContainerID, "type": "tcp", "port": "80", "host_ip": "0.0.0.0", "host_port": "8080"}}
	return h
}

func TestContainersSentWhenTheDockerQueryRanThenUntouched(t *testing.T) {
	h := dockerHarness(t)
	s := New(h.deps)
	ctx := context.Background()
	s.Cycle(ctx)
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(ctx) // docker query not due: containers untouched
	h.now = h.now.Add(time.Hour)
	s.Cycle(ctx)

	got := h.core.Snapshot()
	if len(got) != 3 {
		t.Fatalf("checkins = %d", len(got))
	}
	if !got[0].HasContainers || got[0].Containers != 1 {
		t.Fatalf("first check-in should carry the containers: %+v", got[0])
	}
	c := got[0].Body["containers"].([]any)[0].(map[string]any)
	if c["id"] != testContainerID || c["privileged"] != true || c["started_at"] != "2026-11-28T10:00:00Z" {
		t.Fatalf("container = %+v", c)
	}
	ports := c["ports"].([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["host_port"] != float64(8080) {
		t.Fatalf("ports = %+v", ports)
	}
	if got[1].HasContainers {
		t.Fatal("a check-in between docker runs must omit containers (untouched), not send them again or empty")
	}
	if !got[2].HasContainers {
		t.Fatal("the check-in after the next docker run should carry containers")
	}
	if s.state.LastContainerCount != 1 || s.state.LastContainersSentAt.IsZero() {
		t.Fatalf("state = %+v", s.state)
	}
}

func TestNoDockerDaemonSendsNoContainers(t *testing.T) {
	h := dockerHarness(t)
	h.deps.DockerRunning = func() bool { return false }
	h.runner.docker, h.runner.dockerPorts = nil, nil // what osquery returns without a daemon
	s := New(h.deps)
	s.Cycle(context.Background())
	if got := h.core.Snapshot(); got[0].HasContainers {
		t.Fatal("a host without a Docker daemon sent a container list (it would mark every container stale)")
	}
}

func TestRunningDaemonWithNoContainersSendsAnEmptyList(t *testing.T) {
	h := dockerHarness(t)
	h.runner.docker, h.runner.dockerPorts = nil, nil
	s := New(h.deps)
	s.Cycle(context.Background())
	got := h.core.Snapshot()
	if !got[0].HasContainers || got[0].Containers != 0 {
		t.Fatalf("want an empty, present container list: %+v", got[0])
	}
}

func TestFailedContainersQuerySendsNoContainers(t *testing.T) {
	h := dockerHarness(t)
	h.runner.fail = map[string]error{"docker_containers": errors.New("osqueryi failed")}
	s := New(h.deps)
	s.Cycle(context.Background())
	if got := h.core.Snapshot(); got[0].HasContainers {
		t.Fatal("containers sent although the containers query failed")
	}
	// A failed query retries next cycle, and the list goes out then.
	h.runner.fail = nil
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	if got := h.core.Snapshot(); !got[1].HasContainers {
		t.Fatal("containers not sent after the query recovered")
	}
}

// Without a ports result from the same collection, containers go out with
// no `ports` (the server reads that as "not reported"), never with ports
// from another run.
func TestContainersWithoutAPortsResultOmitPorts(t *testing.T) {
	t.Run("ports query failed", func(t *testing.T) {
		h := dockerHarness(t)
		h.runner.fail = map[string]error{"docker_container_ports": errors.New("osqueryi failed")}
		s := New(h.deps)
		s.Cycle(context.Background())
		assertContainerPorts(t, h.core.Snapshot()[0], 0)
	})
	t.Run("ports query not scheduled", func(t *testing.T) {
		saved := fakecore.Pack
		defer func() { fakecore.Pack = saved }()
		fakecore.Pack = nil
		for _, q := range saved {
			if !hostfacts.IsDockerPortQuery(q["name"].(string)) {
				fakecore.Pack = append(fakecore.Pack, q)
			}
		}
		h := dockerHarness(t)
		s := New(h.deps)
		s.Cycle(context.Background())
		assertContainerPorts(t, h.core.Snapshot()[0], 0)
		if h.runner.ranAny("docker_container_ports") {
			t.Fatal("ran a ports query the schedule does not carry")
		}
	})
}

func assertContainerPorts(t *testing.T, c fakecore.Checkin, want int) {
	t.Helper()
	if !c.HasContainers || c.Containers != 1 {
		t.Fatalf("want one container: %+v", c)
	}
	ct := c.Body["containers"].([]any)[0].(map[string]any)
	ports, has := ct["ports"].([]any)
	if want == 0 && has {
		t.Fatalf("ports sent: %v", ports)
	}
	if want > 0 && len(ports) != want {
		t.Fatalf("ports = %v, want %d", ports, want)
	}
}

// Ports always come from the same collection as the containers they join.
func TestContainersAndPortsComeFromOneCollection(t *testing.T) {
	h := dockerHarness(t)
	s := New(h.deps)
	ctx := context.Background()
	s.Cycle(ctx)
	h.runner.mu.Lock()
	h.runner.dockerPorts = []osquery.Row{
		{"id": testContainerID, "type": "tcp", "port": "80", "host_ip": "0.0.0.0", "host_port": "8080"},
		{"id": testContainerID, "type": "tcp", "port": "443", "host_ip": "0.0.0.0", "host_port": "8443"},
	}
	h.runner.mu.Unlock()
	h.now = h.now.Add(time.Hour)
	s.Cycle(ctx)
	got := h.core.Snapshot()
	assertContainerPorts(t, got[0], 1)
	assertContainerPorts(t, got[1], 2)
}

func TestDaemonMustAnswerBeforeAndAfterTheQueries(t *testing.T) {
	h := dockerHarness(t)
	var answers []bool
	h.deps.DockerRunning = func() bool {
		if len(answers) == 0 {
			return true
		}
		a := answers[0]
		answers = answers[1:]
		return a
	}
	// The daemon stops while the queries run (osquery then returns no rows).
	answers = []bool{true, false}
	h.runner.docker, h.runner.dockerPorts = nil, nil
	s := New(h.deps)
	s.Cycle(context.Background())
	if h.core.Snapshot()[0].HasContainers {
		t.Fatal("an empty list collected while the daemon stopped was sent")
	}
	// It starts while they run: same.
	answers = []bool{false, true}
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	if h.core.Snapshot()[1].HasContainers {
		t.Fatal("a list collected while the daemon started was sent")
	}
	// A change of state makes the queries run again next cycle, not in an hour.
	h.runner.docker = []osquery.Row{{"id": testContainerID, "name": "/web"}}
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	if c := h.core.Snapshot()[2]; !c.HasContainers || c.Containers != 1 {
		t.Fatalf("containers not collected again after the daemon settled: %+v", c)
	}
}

func TestNoDaemonDoesNotRerunTheQueriesEveryCycle(t *testing.T) {
	h := dockerHarness(t)
	h.deps.DockerRunning = func() bool { return false }
	s := New(h.deps)
	s.Cycle(context.Background())
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	n := 0
	for _, q := range h.runner.ran {
		if strings.Contains(q, "docker_containers") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("containers query ran %d times in two cycles without a daemon, want 1 (its interval)", n)
	}
}

func TestConfigChangeDropsTheDockerSnapshot(t *testing.T) {
	h := dockerHarness(t)
	s := New(h.deps)
	s.runDueQueries(context.Background()) // no config yet: nothing
	if err := s.ensureCreds(); err != nil {
		t.Fatal(err)
	}
	s.detectOsquery(context.Background())
	if err := s.fetchConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.runDueQueries(context.Background())
	if s.docker == nil || !s.containersDirty {
		t.Fatal("no snapshot taken")
	}
	if err := s.fetchConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.docker != nil || s.containersDirty {
		t.Fatal("a snapshot taken under the previous config survived a config change")
	}
	if _, due := s.lastRun["docker_containers"]; due {
		t.Fatal("docker queries not made due again")
	}
}

func TestCheckin413DropsContainers(t *testing.T) {
	h := dockerHarness(t)
	h.runner.big = true
	h.core.MaxDecodedBody = 1500
	s := New(h.deps)
	s.Cycle(context.Background())
	got := h.core.Snapshot()
	if len(got) != 1 || got[0].HasContainers || got[0].HasSoftware {
		t.Fatalf("want one heartbeat after 413, got %+v", got)
	}
}
