package sensor

import (
	"context"
	"time"

	"github.com/episki/sensor/internal/hostfacts"
	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/protocol"
)

// dockerSnapshot is one Docker collection: the containers query's rows and,
// when the ports query ran successfully in the same collection, its rows.
// Containers and ports therefore always describe the same moment; a
// container list is never joined with ports from an earlier run.
type dockerSnapshot struct {
	at         time.Time
	containers []osquery.Row
	// ports is nil when the ports query is not scheduled here, was refused,
	// or failed: the list then goes out without ports, which the server
	// reads as "ports not reported", not "no ports".
	ports []osquery.Row
}

// dockerQueries picks the containers and ports queries the schedule carries
// for this platform (nil when absent).
func (s *Sensor) dockerQueries() (containers, ports *protocol.ScheduledQuery) {
	for i := range s.cfg.Osquery.Schedule {
		q := &s.cfg.Osquery.Schedule[i]
		if !hostfacts.PlatformMatches(q.Platform) {
			continue
		}
		switch {
		case containers == nil && hostfacts.IsDockerContainerQuery(q.Name):
			containers = q
		case ports == nil && hostfacts.IsDockerPortQuery(q.Name):
			ports = q
		}
	}
	return containers, ports
}

// runDocker takes a Docker snapshot when the containers query is due: the
// containers query, then the ports query, back to back in one cycle,
// whatever the ports query's own interval. The daemon is asked whether it
// answers before and after both: osquery returns no rows, not an error, when
// there is no daemon, so a snapshot taken while it was down (or going down,
// or coming up) would read as "every container is gone". Any such snapshot
// is discarded and the queries run again next cycle.
func (s *Sensor) runDocker(ctx context.Context, now time.Time) {
	// Record the state of every Docker query in the schedule, applicable or
	// not, for `status`.
	for _, q := range s.cfg.Osquery.Schedule {
		if hostfacts.IsDockerQuery(q.Name) {
			s.runnable(q)
		}
	}
	cq, pq := s.dockerQueries()
	if cq == nil {
		return
	}
	cqs, ok := s.runnable(*cq)
	if !ok || !s.due(*cq, now) {
		return
	}
	before := s.d.DockerRunning()
	rows, err := s.d.Runner.Run(ctx, cq.Query)
	cqs.LastRun = now
	if err != nil {
		cqs.Error = err.Error()
		delete(s.lastRun, cq.Name) // retry next cycle
		s.d.Log.Warn("query failed", "name", cq.Name, "err", err)
		return
	}
	cqs.Error, cqs.Rows = "", len(rows)

	var ports []osquery.Row
	if pq != nil {
		if pqs, ok := s.runnable(*pq); ok {
			prows, perr := s.d.Runner.Run(ctx, pq.Query)
			pqs.LastRun = now
			if perr != nil {
				pqs.Error = perr.Error()
				s.d.Log.Warn("query failed; sending containers without ports", "name", pq.Name, "err", perr)
			} else {
				pqs.Error, pqs.Rows = "", len(prows)
				s.lastRun[pq.Name] = now
				ports = prows
			}
		}
	}
	after := s.d.DockerRunning()
	if !before || !after {
		// No daemon (the usual case on a host without Docker), or one that
		// stopped or started while the queries ran: nothing to send, and
		// whatever was collected earlier is not current either.
		s.dropDockerSnapshot()
		if before != after {
			delete(s.lastRun, cq.Name) // the daemon changed state: look again next cycle
			s.d.Log.Info("Docker daemon started or stopped during the container queries; collecting again next cycle")
			return
		}
		s.lastRun[cq.Name] = now
		return
	}
	s.lastRun[cq.Name] = now
	s.docker = &dockerSnapshot{at: now, containers: rows, ports: ports}
	s.containersDirty = true
}

// dropDockerSnapshot forgets the snapshot and makes the Docker queries due.
func (s *Sensor) dropDockerSnapshot() {
	s.docker, s.containersDirty = nil, false
	for _, name := range append(append([]string{}, hostfacts.DockerContainerQueries...), hostfacts.DockerPortQueries...) {
		delete(s.lastRun, name)
	}
}

// containers builds the snapshot's container list, or nil when there is
// none to send or the host has more containers than the server's cap (a
// truncated list would mark the rest stale).
func (s *Sensor) containers() *[]protocol.ContainerItem {
	if s.docker == nil {
		s.containersDirty = false
		return nil
	}
	items, ok := hostfacts.Containers(s.docker.containers, s.docker.ports)
	if !ok {
		s.d.Log.Warn("more Docker containers than the server accepts; not sending the container list", "limit", protocol.MaxContainers)
		s.containersDirty = false
		return nil
	}
	return &items
}
