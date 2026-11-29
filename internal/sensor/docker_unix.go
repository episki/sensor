//go:build !windows

package sensor

import (
	"net"
	"os"
	"time"
)

// dockerSocket is where osquery's docker tables look by default
// (--docker_socket); Docker Desktop on macOS links it to the user's socket.
const dockerSocket = "/var/run/docker.sock"

// DockerRunning reports whether a Docker daemon accepts connections on the
// socket osquery reads. It connects and closes at once, sending nothing:
// the only question is whether "no rows" from osquery means "no containers"
// or "no daemon", which osquery itself does not say.
func DockerRunning() bool {
	fi, err := os.Stat(dockerSocket)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	conn, err := net.DialTimeout("unix", dockerSocket, 2*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
