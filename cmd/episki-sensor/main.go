// Command episki-sensor is episki's open-source endpoint sensor.
package main

import (
	"os"

	"github.com/episki/sensor/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], cli.Env{}))
}
