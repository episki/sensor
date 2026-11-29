package sensor

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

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

func TestFailedDockerQuerySendsNoContainers(t *testing.T) {
	for _, failing := range []string{"docker_containers", "docker_container_ports"} {
		t.Run(failing, func(t *testing.T) {
			h := dockerHarness(t)
			h.runner.fail = map[string]error{failing: errors.New("osqueryi failed")}
			s := New(h.deps)
			s.Cycle(context.Background())
			if got := h.core.Snapshot(); got[0].HasContainers {
				t.Fatalf("containers sent although %s failed", failing)
			}
			// Once the failing query recovers (failed queries retry next
			// cycle), the list goes out.
			h.runner.fail = nil
			h.now = h.now.Add(15 * time.Minute)
			s.Cycle(context.Background())
			if got := h.core.Snapshot(); !got[1].HasContainers {
				t.Fatal("containers not sent after the query recovered")
			}
		})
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
