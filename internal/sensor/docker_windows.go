package sensor

// DockerRunning is false on Windows: the server's pack has no Docker query
// for it.
func DockerRunning() bool { return false }
