package hostfacts

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/protocol"
)

const (
	idA = "aaaaaaaaaaaa1111111111111111111111111111111111111111111111111111"
	idB = "bbbbbbbbbbbb"
)

func TestContainersMapsRowsAndJoinsPortsByID(t *testing.T) {
	containers := []osquery.Row{
		{"id": strings.ToUpper(idA), "name": "/web", "image": "nginx:1.27", "image_id": "sha256:abc", "state": "running", "privileged": "1", "started_at": "2026-11-28T10:11:12.123456789Z"},
		{"id": idB, "name": "/db", "image": "postgres:16", "state": "exited", "privileged": "0", "started_at": "1764324672"},
		{"id": "not-hex", "name": "/junk"},
		{"id": idB, "name": "/duplicate"},
	}
	ports := []osquery.Row{
		{"id": idA, "type": "TCP", "port": "80", "host_ip": "0.0.0.0", "host_port": "8080"},
		{"id": idA, "type": "tcp", "port": "80", "host_ip": "::", "host_port": "8080"},
		{"id": idA, "type": "tcp", "port": "80", "host_ip": "0.0.0.0", "host_port": "8080"}, // duplicate
		{"id": idA, "type": "tcp", "port": "443", "host_ip": "", "host_port": "0"},          // unpublished
		{"id": idB, "type": "tcp", "port": "junk"},
		{"id": "cccccccccccc", "type": "tcp", "port": "22"}, // no such container
	}
	got, ok := Containers(containers, ports)
	if !ok || len(got) != 2 {
		t.Fatalf("got %d containers, ok=%v: %+v", len(got), ok, got)
	}
	a, b := got[0], got[1]
	if a.ID != idA || *a.Name != "/web" || *a.Image != "nginx:1.27" || *a.ImageID != "sha256:abc" || *a.State != "running" {
		t.Fatalf("a = %+v", a)
	}
	if a.Privileged == nil || !*a.Privileged || b.Privileged == nil || *b.Privileged {
		t.Fatalf("privileged a=%v b=%v", a.Privileged, b.Privileged)
	}
	if *a.StartedAt != "2026-11-28T10:11:12Z" || *b.StartedAt != "2025-11-28T10:11:12Z" {
		t.Fatalf("started_at a=%s b=%s", *a.StartedAt, *b.StartedAt)
	}
	if len(a.Ports) != 3 {
		t.Fatalf("ports = %+v", a.Ports)
	}
	if a.Ports[0].Port != 80 || *a.Ports[0].Protocol != "tcp" || *a.Ports[0].HostIP != "0.0.0.0" || *a.Ports[0].HostPort != 8080 {
		t.Fatalf("port 0 = %+v", a.Ports[0])
	}
	if p := a.Ports[2]; p.Port != 443 || p.HostIP != nil || p.HostPort != nil {
		t.Fatalf("unpublished port = %+v", p)
	}
	if len(b.Ports) != 0 {
		t.Fatalf("b ports = %+v", b.Ports)
	}
	// The wire shape: unknowns omitted, network_mode never sent.
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "network_mode") || strings.Contains(string(raw), "ports") || strings.Contains(string(raw), "image_id") {
		t.Fatalf("b json = %s", raw)
	}
}

func TestContainersEmptyIsAnEmptyListNotNil(t *testing.T) {
	got, ok := Containers(nil, nil)
	if !ok || got == nil || len(got) != 0 {
		t.Fatalf("got %#v ok=%v", got, ok)
	}
	raw, _ := json.Marshal(protocol.CheckinRequest{Containers: &got})
	if !strings.Contains(string(raw), `"containers":[]`) {
		t.Fatalf("json = %s", raw)
	}
}

func TestContainersOverTheCapIsNotSent(t *testing.T) {
	rows := make([]osquery.Row, protocol.MaxContainers+1)
	for i := range rows {
		rows[i] = osquery.Row{"id": strings.Repeat("0", 52) + leftPad12(i)}
	}
	if got, ok := Containers(rows, nil); ok || got != nil {
		t.Fatalf("over the cap: got %d, ok=%v", len(got), ok)
	}
	if got, ok := Containers(rows[:protocol.MaxContainers], nil); !ok || len(got) != protocol.MaxContainers {
		t.Fatalf("at the cap: got %d, ok=%v", len(got), ok)
	}
}

func leftPad12(i int) string { return fmt.Sprintf("%012d", i) }

func TestOsqueryBoolAndDockerTime(t *testing.T) {
	for in, want := range map[string]string{"1": "true", "0": "false", "true": "true", "": "nil", "yes": "nil"} {
		got := osqueryBool(in)
		s := "nil"
		if got != nil {
			s = map[bool]string{true: "true", false: "false"}[*got]
		}
		if s != want {
			t.Errorf("osqueryBool(%q) = %s, want %s", in, s, want)
		}
	}
	for in, want := range map[string]string{
		"0001-01-01T00:00:00Z":           "",
		"0":                              "",
		"-5":                             "",
		"garbage":                        "",
		"2026-01-02T03:04:05+02:00":      "2026-01-02T01:04:05Z",
		"2026-01-02T03:04:05.999999999Z": "2026-01-02T03:04:05Z",
	} {
		got := dockerTime(in)
		if (got == nil && want != "") || (got != nil && *got != want) {
			t.Errorf("dockerTime(%q) = %v, want %q", in, got, want)
		}
	}
}

func TestContainerFieldsAreBounded(t *testing.T) {
	got, _ := Containers([]osquery.Row{{"id": idB, "name": strings.Repeat("n", 400), "image": strings.Repeat("i", 600), "state": strings.Repeat("s", 40)}}, nil)
	c := got[0]
	if len(*c.Name) != protocol.MaxContainerName || len(*c.Image) != protocol.MaxContainerImage || len(*c.State) != protocol.MaxContainerState {
		t.Fatalf("lengths %d %d %d", len(*c.Name), len(*c.Image), len(*c.State))
	}
}
