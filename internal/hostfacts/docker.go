package hostfacts

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/protocol"
)

// Docker query names in the server's pack (EAOS-320). The pack carries one
// copy per platform because a scheduled query has a single platform; the
// SQL is the same.
const (
	QDockerContainers           = "docker_containers"
	QDockerContainersDarwin     = "docker_containers_darwin"
	QDockerContainerPorts       = "docker_container_ports"
	QDockerContainerPortsDarwin = "docker_container_ports_darwin"
)

// DockerContainerQueries feed the container list; DockerPortQueries add each
// container's published ports.
var (
	DockerContainerQueries = []string{QDockerContainers, QDockerContainersDarwin}
	DockerPortQueries      = []string{QDockerContainerPorts, QDockerContainerPortsDarwin}
)

// IsDockerContainerQuery reports whether name lists containers.
func IsDockerContainerQuery(name string) bool { return contains(DockerContainerQueries, name) }

// IsDockerPortQuery reports whether name lists container ports.
func IsDockerPortQuery(name string) bool { return contains(DockerPortQueries, name) }

// IsDockerQuery reports whether name feeds `containers`.
func IsDockerQuery(name string) bool { return IsDockerContainerQuery(name) || IsDockerPortQuery(name) }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

var containerIDRE = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// Containers maps docker_containers rows, joined by id with
// docker_container_ports rows, to the server's container list, sorted by id.
// A row without a valid id is dropped (the server would refuse the whole
// body for it). ok is false when the host has more containers than the
// server's cap: the list replaces the full set server-side, so a truncated
// one would mark the rest stale, and the caller sends nothing instead.
func Containers(containerRows, portRows []osquery.Row) (items []protocol.ContainerItem, ok bool) {
	ports := map[string][]protocol.ContainerPort{}
	seenPort := map[string]bool{}
	for _, r := range portRows {
		id := strings.ToLower(strings.TrimSpace(r["id"]))
		if !containerIDRE.MatchString(id) {
			continue
		}
		p, valid := containerPort(r)
		if !valid {
			continue
		}
		key := id + "|" + strconv.Itoa(p.Port) + "|" + deref(p.Protocol) + "|" + deref(p.HostIP) + "|" + strconv.Itoa(derefInt(p.HostPort))
		if seenPort[key] || len(ports[id]) >= protocol.MaxContainerPorts {
			continue
		}
		seenPort[key] = true
		ports[id] = append(ports[id], p)
	}

	items = []protocol.ContainerItem{}
	seen := map[string]bool{}
	for _, r := range containerRows {
		id := strings.ToLower(strings.TrimSpace(r["id"]))
		if !containerIDRE.MatchString(id) || seen[id] {
			continue
		}
		seen[id] = true
		c := protocol.ContainerItem{
			ID:         id,
			Name:       opt(r["name"], protocol.MaxContainerName),
			Image:      opt(r["image"], protocol.MaxContainerImage),
			ImageID:    opt(r["image_id"], protocol.MaxContainerImageID),
			State:      opt(r["state"], protocol.MaxContainerState),
			Privileged: osqueryBool(r["privileged"]),
			StartedAt:  dockerTime(r["started_at"]),
			Ports:      ports[id],
		}
		if len(c.Ports) > 0 {
			sort.Slice(c.Ports, func(i, j int) bool { return portLess(c.Ports[i], c.Ports[j]) })
		}
		items = append(items, c)
	}
	if len(items) > protocol.MaxContainers {
		return nil, false
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, true
}

func containerPort(r osquery.Row) (protocol.ContainerPort, bool) {
	port, err := strconv.Atoi(strings.TrimSpace(r["port"]))
	if err != nil || port < 0 || port > 65535 {
		return protocol.ContainerPort{}, false
	}
	p := protocol.ContainerPort{Port: port}
	if proto := strings.ToLower(truncate(r["type"], protocol.MaxPortProtocol)); proto != "" {
		p.Protocol = &proto
	}
	p.HostIP = opt(r["host_ip"], protocol.MaxPortHostIP)
	// Docker reports an unpublished port with host port 0.
	if hp, err := strconv.Atoi(strings.TrimSpace(r["host_port"])); err == nil && hp > 0 && hp <= 65535 {
		p.HostPort = &hp
	}
	return p, true
}

func portLess(a, b protocol.ContainerPort) bool {
	if a.Port != b.Port {
		return a.Port < b.Port
	}
	if deref(a.Protocol) != deref(b.Protocol) {
		return deref(a.Protocol) < deref(b.Protocol)
	}
	if deref(a.HostIP) != deref(b.HostIP) {
		return deref(a.HostIP) < deref(b.HostIP)
	}
	return derefInt(a.HostPort) < derefInt(b.HostPort)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefInt(n *int) int {
	if n == nil {
		return 0
	}
	return *n
}

// osqueryBool reads osquery's integer booleans ("1" / "0"); anything else is
// unknown, not false.
func osqueryBool(s string) *bool {
	var v bool
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true":
		v = true
	case "0", "false":
		v = false
	default:
		return nil
	}
	return &v
}

// dockerTime turns a container start time into RFC 3339 UTC. osquery passes
// Docker's own string through (RFC 3339 with nanoseconds); some builds give
// unix seconds. Docker's zero time (a container never started) and anything
// unparseable are omitted rather than guessed.
func dockerTime(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > protocol.MaxContainerStartedAt {
		return nil
	}
	var t time.Time
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n <= 0 {
			return nil
		}
		t = time.Unix(n, 0)
	} else {
		parsed, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return nil
		}
		t = parsed
	}
	if t.Year() < 2000 || t.Year() > 9999 {
		return nil
	}
	v := t.UTC().Format(time.RFC3339)
	return &v
}
